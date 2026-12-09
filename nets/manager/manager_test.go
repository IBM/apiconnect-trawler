package manager

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IBM/alchemy-logging/src/go/alog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"nets"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

var testLogger = alog.UseChannel("manager_tests")

var m Manager

// You can use testing.T, if you want to test the code without benchmarking
func setup() {
	m = Manager{}
	m.registerMetrics()
}

func TestInit(t *testing.T) {

	if len(m.metrics) == 0 {
		setup()
	}
	m.Disabled = false

	if m.Disabled {
		t.Errorf("got %t want %t", m.Disabled, false)
	}
}

func TestRegisterMetrics(t *testing.T) {
	assert := assert.New(t)
	if len(m.metrics) == 0 {
		setup()
	}
	assert.IsType(prometheus.GaugeVec{}, *m.metrics["cloudInfo"])
	assert.Equal(14, len(m.metrics))
}

func TestTopologyValues(t *testing.T) {
	assert := assert.New(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(r.URL.Path, "/api/cloud/topology")
		assert.Equal(r.Header.Get("Accept"), "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"cloud_id":"123445","cloud_name":"test-cloud","counts":{"provider_orgs":23}}`))
	}))
	defer server.Close()

	config := ManagerNetConfig{
		Host:     server.URL,
		Insecure: true, // accept the test server's self-signed certificate
	}
	m := Manager{Config: config}

	testLogger.Log(alog.DEBUG, "manager: %v", m)
	assert.Equal(server.Config.Addr, "")
	ti, err := m.getTopologyInfo(server.URL)
	testLogger.Log(alog.DEBUG, "cloud topology: %v", ti)
	assert.Nil(err)
	assert.Equal(float64(23), ti.Counts.ProviderOrgs)

}

func TestWebhookStats(t *testing.T) {
	assert := assert.New(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(r.URL.Path, "/api/catalogs/org/catalog/configured-gateway-services")
		assert.Equal(r.Header.Get("Accept"), "application/json")
		assert.Contains(r.Header.Get("Authorization"), "Bearer")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"total_results":1,"results":["name":"gateway1", "gateway_processing_status":{"service_up_to_date":true,"number_of_outstanding_sent_events":10, "number_of_outstanding_queued_events":10}]}`))
	}))
	defer server.Close()

	config := ManagerNetConfig{
		Host:     server.URL,
		Insecure: true, // accept the test server's self-signed certificate
	}
	m := Manager{Config: config, orgToken: nets.Token{Token: "test-token"}}
	testLogger.Log(alog.DEBUG, "manager: %v", m)

	assert.Equal(server.Config.Addr, "")
	m.getWebhookStats(server.URL, "org", "catalog")

}

const testMCUID = "a1b564d7-8a02-43d2-8285-2d6789c55d50"

func mockManagementClusterList() *unstructured.UnstructuredList {
	cr := unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "management.apiconnect.ibm.com/v1beta1",
		"kind":       "ManagementCluster",
		"metadata": map[string]interface{}{
			"name":      "apim",
			"namespace": "default",
		},
		"spec": map[string]interface{}{
			"members": 3,
		},
		"status": map[string]interface{}{
			"versions": map[string]interface{}{
				"reconciled": "20.1.2.3",
			},
			"services": map[string]interface{}{
				"juhu": "management-juhu",
			},
		},
	}}
	cr.SetUID(types.UID(testMCUID))
	list := &unstructured.UnstructuredList{}
	list.Items = append(list.Items, cr)
	return list
}

func juhuService(ownerUID string) *corev1.Service {
	controller := true
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Name:      "management-juhu",
		Namespace: "default",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "management.apiconnect.ibm.com/v1beta1",
			Kind:       "ManagementCluster",
			Name:       "apim",
			UID:        types.UID(ownerUID),
			Controller: &controller,
		}},
	}}
}

// stubClusterLookups replaces the Kubernetes API lookups used by findAPIM
// with the given custom resource list and clientset for the duration of the
// test.
func stubClusterLookups(t *testing.T, crList *unstructured.UnstructuredList, clientset kubernetes.Interface) {
	t.Helper()
	previousList, previousClient := getCustomResourceList, getKubeClient
	getCustomResourceList = func(group, version, resource, namespace string) *unstructured.UnstructuredList {
		return crList
	}
	getKubeClient = func() kubernetes.Interface { return clientset }
	t.Cleanup(func() {
		getCustomResourceList, getKubeClient = previousList, previousClient
	})
}

const topologyJSON = `{"cloud_id":"123445","cloud_name":"test-cloud","counts":{"provider_orgs":23},
"orgs":{"total_results":1,"results":[{"id":"org1","name":"org1","title":"org1","counts":{},
"catalogs":{"total_results":1,"results":[{"id":"cat1","name":"cat1","counts":{}}]}}]}}`

const webhookJSON = `{"total_results":1,"results":[{"name":"gateway1","service_version":"1.0",
"gateway_processing_status":{"service_up_to_date":true,"number_of_outstanding_sent_events":10,
"number_of_outstanding_queued_events":10}}]}`

func managementTestServer(requests *int) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests++
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/token"):
			w.Write([]byte(`{"access_token":"hello","token_type":"Bearer","expires_in":3600}`))
		case strings.HasSuffix(r.URL.Path, "/api/cloud/topology"):
			w.Write([]byte(topologyJSON))
		case strings.Contains(r.URL.Path, "configured-gateway-services"):
			w.Write([]byte(webhookJSON))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestFindAPIM(t *testing.T) {
	assert := assert.New(t)
	if len(m.metrics) == 0 {
		setup()
	}

	requests := 0
	server := managementTestServer(&requests)
	defer server.Close()

	// The management server endpoint named in the ManagementCluster status is
	// verified against the Service owned by the ManagementCluster, then
	// reached through the operator-supplied host override
	stubClusterLookups(t, mockManagementClusterList(), fake.NewSimpleClientset(juhuService(testMCUID)))
	t.Setenv("MGMT_HOST", server.URL)

	m.Config.Insecure = true // accept the test server's self-signed certificate

	// Expect to see counts but not webhook status
	m.Config.ProcessOrgMetrics = false
	err := m.findAPIM()
	assert.Empty(err)
	assert.Equal(1, testutil.CollectAndCount(m.metrics["porgGauge"], "manager_provider_orgs_total"))
	assert.Equal(0, testutil.CollectAndCount(m.metrics["outstandingSent"], "manager_gateway_processing_outstanding_sent_events"))

	m.Config.ProcessOrgMetrics = true
	err = m.findAPIM()
	assert.Empty(err)
	// Expect to see both counts and webhook status (the webhook metrics are
	// only published when organizations are processed)
	assert.Equal(1, testutil.CollectAndCount(m.metrics["porgGauge"], "manager_provider_orgs_total"))
	assert.Equal(1, testutil.CollectAndCount(m.metrics["outstandingSent"], "manager_gateway_processing_outstanding_sent_events"))
}

func TestFindAPIMRejectsUnverifiedService(t *testing.T) {
	assert := assert.New(t)
	if len(m.metrics) == 0 {
		setup()
	}

	requests := 0
	server := managementTestServer(&requests)
	defer server.Close()

	// The Service named in the ManagementCluster status exists but is
	// controlled by another object: no credentials must be sent to it
	stubClusterLookups(t, mockManagementClusterList(), fake.NewSimpleClientset(juhuService("attacker")))
	t.Setenv("MGMT_HOST", "")

	m.Config.Insecure = true

	rejectedBefore, err := testutil.GatherAndCount(prometheus.DefaultGatherer, "trawler_rejected_endpoints_total")
	assert.Empty(err)
	err = m.findAPIM()
	assert.Empty(err)
	assert.Equal(0, requests)
	rejectedAfter, err := testutil.GatherAndCount(prometheus.DefaultGatherer, "trawler_rejected_endpoints_total")
	assert.Empty(err)
	assert.Less(rejectedBefore, rejectedAfter)
}
