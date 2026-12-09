package datapower

import (
	"fmt"
	"regexp"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Discovery of DataPower pods that are safe to send the REST management
// credentials to.
//
// Pod labels can be set by anyone who can create a pod, so a label match on
// its own is not enough to trust a pod with the DataPower credentials. Instead
// discovery starts from the GatewayCluster custom resources and only trusts
// objects that are controlled (by UID) by that GatewayCluster:
//
//  1. the Service owned by the GatewayCluster supplies the pod selector
//  2. the DataPowerService owned by the GatewayCluster lists, in its status,
//     the pods the operator has created - a pod must be in that list
//  3. the pod must be controlled by a StatefulSet and be named like one of its
//     pods
//
// Anything that fails these checks is rejected before any request is made.

const (
	gatewayClusterGroup = "gateway.apiconnect.ibm.com"
	gatewayClusterKind  = "GatewayCluster"

	instanceLabel = "crd.apiconnect.ibm.com/instance"
	kindLabel     = "crd.apiconnect.ibm.com/kind"
	kindValue     = "datapower"
)

var (
	gatewayClusterGVR = schema.GroupVersionResource{
		Group: gatewayClusterGroup, Version: "v1beta1", Resource: "gatewayclusters",
	}
	dataPowerServiceGVR = schema.GroupVersionResource{
		Group: "datapower.ibm.com", Version: "v1beta3", Resource: "datapowerservices",
	}
)

// Reasons a pod, or a whole gateway cluster, is rejected. These are used as
// label values on the rejected pods metric.
const (
	reasonNoService          = "no_owned_service"
	reasonNoDataPowerService = "no_owned_datapowerservice"
	reasonNotListed          = "not_in_datapowerservice_status"
	reasonBadOwner           = "unexpected_owner"
	reasonBadName            = "unexpected_name"
	reasonLookupFailed       = "lookup_failed"
)

type gatewayCluster struct {
	Name      string
	Namespace string
	UID       string
}

// controlledBy returns true if one of the owner references is the controller
// reference to an object of the given API group and kind with the given UID.
func controlledBy(owners []metav1.OwnerReference, group string, kind string, uid string) bool {
	for _, owner := range owners {
		if owner.Controller == nil || !*owner.Controller {
			continue
		}
		gv, err := schema.ParseGroupVersion(owner.APIVersion)
		if err != nil {
			continue
		}
		if gv.Group == group && owner.Kind == kind && string(owner.UID) == uid {
			return true
		}
	}
	return false
}

// gatewayClusters converts the unstructured GatewayCluster list in to the
// fields needed for discovery.
func gatewayClusters(items []unstructured.Unstructured) []gatewayCluster {
	clusters := make([]gatewayCluster, 0, len(items))
	for _, item := range items {
		clusters = append(clusters, gatewayCluster{
			Name:      item.GetName(),
			Namespace: item.GetNamespace(),
			UID:       string(item.GetUID()),
		})
	}
	return clusters
}

// ownedServiceSelector returns the pod selector of the Service controlled by
// the gateway cluster. Services that are not controlled by the GatewayCluster
// (matching on UID), or whose selector does not select DataPower pods of this
// instance, are ignored.
func ownedServiceSelector(gc gatewayCluster, services []corev1.Service) (map[string]string, bool) {
	for _, svc := range services {
		if !controlledBy(svc.OwnerReferences, gatewayClusterGroup, gatewayClusterKind, gc.UID) {
			continue
		}
		if svc.Spec.Selector[kindLabel] != kindValue || svc.Spec.Selector[instanceLabel] != gc.Name {
			continue
		}
		return svc.Spec.Selector, true
	}
	return nil, false
}

// ownedPodNames returns the set of pod names listed in the status of the
// DataPowerService objects controlled by the gateway cluster. The second
// return value is false when no such DataPowerService was found.
func ownedPodNames(gc gatewayCluster, items []unstructured.Unstructured) (map[string]struct{}, bool) {
	names := map[string]struct{}{}
	found := false
	for _, item := range items {
		if !controlledBy(item.GetOwnerReferences(), gatewayClusterGroup, gatewayClusterKind, gc.UID) {
			continue
		}
		found = true
		pods, _, err := unstructured.NestedStringSlice(item.Object, "status", "pods")
		if err != nil {
			continue
		}
		for _, name := range pods {
			names[name] = struct{}{}
		}
	}
	return names, found
}

// validatePod returns an empty string if the pod may be sent credentials,
// otherwise the reason it was rejected.
func validatePod(pod *corev1.Pod, allowed map[string]struct{}) string {
	if _, ok := allowed[pod.Name]; !ok {
		return reasonNotListed
	}
	var stsName string
	for _, owner := range pod.OwnerReferences {
		if owner.Controller == nil || !*owner.Controller || owner.Kind != "StatefulSet" {
			continue
		}
		if gv, err := schema.ParseGroupVersion(owner.APIVersion); err == nil && gv.Group == "apps" {
			stsName = owner.Name
		}
	}
	if stsName == "" {
		return reasonBadOwner
	}
	if !regexp.MustCompile("^" + regexp.QuoteMeta(stsName) + "-[0-9]+$").MatchString(pod.Name) {
		return reasonBadName
	}
	return ""
}

func (g gatewayCluster) String() string {
	return fmt.Sprintf("%s/%s", g.Namespace, g.Name)
}
