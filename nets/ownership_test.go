package nets

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

const mcUID = "a1b564d7-8a02-43d2-8285-2d6789c55d50"

func ptr(b bool) *bool { return &b }

func owner(group string, kind string, uid string, controller bool) metav1.OwnerReference {
	apiVersion := group + "/v1beta1"
	if group == "" {
		apiVersion = "v1"
	}
	return metav1.OwnerReference{
		APIVersion: apiVersion,
		Kind:       kind,
		Name:       "owner",
		UID:        types.UID(uid),
		Controller: ptr(controller),
	}
}

func ownedService(name string, namespace string, owners ...metav1.OwnerReference) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       namespace,
			OwnerReferences: owners,
		},
	}
}

func TestControlledBy(t *testing.T) {
	tests := []struct {
		name  string
		owner metav1.OwnerReference
		match bool
	}{
		{"controller owner with matching UID", owner("management.apiconnect.ibm.com", "ManagementCluster", mcUID, true), true},
		{"owner with a different UID", owner("management.apiconnect.ibm.com", "ManagementCluster", "other", true), false},
		{"owner of a different kind", owner("management.apiconnect.ibm.com", "AnalyticsCluster", mcUID, true), false},
		{"owner from a different group", owner("gateway.apiconnect.ibm.com", "ManagementCluster", mcUID, true), false},
		{"owner is not the controller", owner("management.apiconnect.ibm.com", "ManagementCluster", mcUID, false), false},
		{"owner with unparseable apiVersion", metav1.OwnerReference{APIVersion: "::", Kind: "ManagementCluster", UID: types.UID(mcUID), Controller: ptr(true)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.match, ControlledBy([]metav1.OwnerReference{tt.owner}, "management.apiconnect.ibm.com", "ManagementCluster", mcUID))
		})
	}
	assert.False(t, ControlledBy(nil, "management.apiconnect.ibm.com", "ManagementCluster", mcUID))
}

func TestOwnedServiceURL(t *testing.T) {
	const ns = "apic"

	juhu := ownedService("management-juhu", ns, owner("management.apiconnect.ibm.com", "ManagementCluster", mcUID, true))
	spoofed := ownedService("evil", ns, owner("management.apiconnect.ibm.com", "ManagementCluster", "attacker", true))
	unowned := ownedService("orphan", ns)

	tests := []struct {
		name        string
		serviceName string
		ok          bool
		url         string
	}{
		{"service owned by the custom resource", "management-juhu", true, "https://management-juhu.apic.svc:2000"},
		{"service owned by another object", "evil", false, ""},
		{"service with no owner", "orphan", false, ""},
		{"service that does not exist", "missing", false, ""},
		{"empty service name", "", false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fake.NewSimpleClientset(juhu, spoofed, unowned)
			url, ok := OwnedServiceURL(clientset, "manager", "management.apiconnect.ibm.com", "ManagementCluster", mcUID, ns, tt.serviceName, 2000)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.url, url)
		})
	}
}
