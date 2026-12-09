package nets

import (
	"context"
	"fmt"

	"github.com/IBM/alchemy-logging/src/go/alog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
)

// Verification that a Service referenced from a custom resource status is
// really owned by that custom resource, before any credentials are sent to
// it.
//
// Status fields can be written by any principal that can write the custom
// resource (or its status), so a status field on its own is not enough to
// trust an endpoint with credentials - the same lesson as the DataPower pod
// discovery label. The Service named in the status must be controlled (by
// UID) by the custom resource that names it before it is used as a target.

// Reasons an endpoint is rejected. These are used as label values on the
// rejected endpoints metric.
const (
	ReasonNoServiceName = "no_service_name"
	ReasonLookupFailed  = "lookup_failed"
	ReasonNotOwned      = "not_owned"
)

var rejectedEndpoints = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "trawler_rejected_endpoints_total",
	Help: "endpoints not contacted because the service naming them is not owned by the custom resource that referenced it",
}, []string{"net", "namespace", "reason"})

// Reject records that an endpoint was not contacted because it could not be
// verified as belonging to the custom resource that referenced it.
func Reject(net string, namespace string, reason string, format string, args ...any) {
	log.Log(alog.WARNING, "Not contacting %s endpoint in namespace %s (%s): %s", net, namespace, reason, fmt.Sprintf(format, args...))
	rejectedEndpoints.WithLabelValues(net, namespace, reason).Inc()
}

// ControlledBy returns true if one of the owner references is the controller
// reference to an object of the given API group and kind with the given UID.
func ControlledBy(owners []metav1.OwnerReference, group string, kind string, uid string) bool {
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

// OwnedServiceURL returns https://<name>.<namespace>.svc:<port> for the
// Service with the given name in the given namespace, but only if that
// Service is controlled by the custom resource identified by group, kind and
// uid. The second return value is false when the Service does not exist or is
// not controlled by the custom resource, in which case no request - and in
// particular no credential - must be sent to it.
func OwnedServiceURL(clientset kubernetes.Interface, net string, group string, kind string, uid string, namespace string, serviceName string, port int) (string, bool) {
	if serviceName == "" {
		Reject(net, namespace, ReasonNoServiceName, "%s %s does not name a service in its status", kind, uid)
		return "", false
	}
	svc, err := clientset.CoreV1().Services(namespace).Get(context.Background(), serviceName, metav1.GetOptions{})
	if err != nil {
		Reject(net, namespace, ReasonLookupFailed, "failed to get service %s/%s: %v", namespace, serviceName, err)
		return "", false
	}
	if !ControlledBy(svc.OwnerReferences, group, kind, uid) {
		Reject(net, namespace, ReasonNotOwned, "service %s/%s is not controlled by %s %s", namespace, serviceName, kind, uid)
		return "", false
	}
	return fmt.Sprintf("https://%s.%s.svc:%d", svc.Name, svc.Namespace, port), true
}
