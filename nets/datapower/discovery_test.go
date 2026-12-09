package datapower

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

const gcUID = "cc36dd37-0ccc-4194-a332-80b135503218"

var testGC = gatewayCluster{Name: "gw", Namespace: "ns", UID: gcUID}

func ptr(b bool) *bool { return &b }

func gcOwner(uid string) metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: "gateway.apiconnect.ibm.com/v1beta1",
		Kind:       "GatewayCluster",
		Name:       "gw",
		UID:        types.UID(uid),
		Controller: ptr(true),
	}
}

func service(owner metav1.OwnerReference, selector map[string]string) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{owner}},
		Spec:       corev1.ServiceSpec{Selector: selector},
	}
}

var goodSelector = map[string]string{instanceLabel: "gw", kindLabel: kindValue}

func TestOwnedServiceSelector(t *testing.T) {
	notController := gcOwner(gcUID)
	notController.Controller = ptr(false)
	otherKind := gcOwner(gcUID)
	otherKind.Kind = "ManagementCluster"

	tests := []struct {
		name     string
		services []corev1.Service
		found    bool
	}{
		{"owned service", []corev1.Service{service(gcOwner(gcUID), goodSelector)}, true},
		{"no services", nil, false},
		{"service with no owner", []corev1.Service{{Spec: corev1.ServiceSpec{Selector: goodSelector}}}, false},
		{"owner with a different UID", []corev1.Service{service(gcOwner("other"), goodSelector)}, false},
		{"owner is not the controller", []corev1.Service{service(notController, goodSelector)}, false},
		{"owner of a different kind", []corev1.Service{service(otherKind, goodSelector)}, false},
		{"selector for another instance", []corev1.Service{service(gcOwner(gcUID), map[string]string{instanceLabel: "other", kindLabel: kindValue})}, false},
		{"selector without kind", []corev1.Service{service(gcOwner(gcUID), map[string]string{instanceLabel: "gw"})}, false},
		{"spoof service skipped, real one used", []corev1.Service{
			service(gcOwner("other"), map[string]string{instanceLabel: "gw", kindLabel: kindValue, "x": "y"}),
			service(gcOwner(gcUID), goodSelector),
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selector, found := ownedServiceSelector(testGC, tt.services)
			assert.Equal(t, tt.found, found)
			if found {
				assert.Equal(t, goodSelector, selector)
			}
		})
	}
}

func dps(uid string, pods ...any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "datapower.ibm.com/v1beta3",
		"kind":       "DataPowerService",
		"metadata": map[string]any{
			"name":      "gw",
			"namespace": "ns",
			"ownerReferences": []any{map[string]any{
				"apiVersion": "gateway.apiconnect.ibm.com/v1beta1",
				"kind":       "GatewayCluster",
				"name":       "gw",
				"uid":        uid,
				"controller": true,
			}},
		},
		"status": map[string]any{"pods": pods},
	}}
}

func TestOwnedPodNames(t *testing.T) {
	names, found := ownedPodNames(testGC, []unstructured.Unstructured{dps(gcUID, "gw-0", "gw-1")})
	assert.True(t, found)
	assert.Equal(t, map[string]struct{}{"gw-0": {}, "gw-1": {}}, names)

	// Not controlled by this gateway cluster
	names, found = ownedPodNames(testGC, []unstructured.Unstructured{dps("other", "evil-0")})
	assert.False(t, found)
	assert.Empty(t, names)

	// Controlled by this gateway cluster but with no pods in the status
	names, found = ownedPodNames(testGC, []unstructured.Unstructured{dps(gcUID)})
	assert.True(t, found)
	assert.Empty(t, names)

	// Nothing found at all
	_, found = ownedPodNames(testGC, nil)
	assert.False(t, found)
}

func stsPod(name string, ownerAPIVersion string, ownerKind string, ownerName string, controller bool) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: name,
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: ownerAPIVersion, Kind: ownerKind, Name: ownerName, Controller: ptr(controller),
		}},
	}}
}

func TestValidatePod(t *testing.T) {
	allowed := map[string]struct{}{"gw-0": {}, "gw-1": {}, "gw-x": {}, "other": {}}

	assert.Equal(t, "", validatePod(stsPod("gw-0", "apps/v1", "StatefulSet", "gw", true), allowed))
	assert.Equal(t, "", validatePod(stsPod("gw-1", "apps/v1", "StatefulSet", "gw", true), allowed))

	// Looks right, but the operator did not report it
	assert.Equal(t, reasonNotListed, validatePod(stsPod("gw-2", "apps/v1", "StatefulSet", "gw", true), allowed))
	// No owner at all
	assert.Equal(t, reasonBadOwner, validatePod(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "gw-0"}}, allowed))
	// Owner is not a StatefulSet
	assert.Equal(t, reasonBadOwner, validatePod(stsPod("gw-0", "apps/v1", "ReplicaSet", "gw", true), allowed))
	// Owner is a StatefulSet from another API group
	assert.Equal(t, reasonBadOwner, validatePod(stsPod("gw-0", "example.com/v1", "StatefulSet", "gw", true), allowed))
	// Owner is not the controller
	assert.Equal(t, reasonBadOwner, validatePod(stsPod("gw-0", "apps/v1", "StatefulSet", "gw", false), allowed))
	// Name is not an ordinal of the owning StatefulSet
	assert.Equal(t, reasonBadName, validatePod(stsPod("gw-x", "apps/v1", "StatefulSet", "gw", true), allowed))
	assert.Equal(t, reasonBadName, validatePod(stsPod("other", "apps/v1", "StatefulSet", "gw", true), allowed))
}
