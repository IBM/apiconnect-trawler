package analytics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

const testA7sUID = "635a291e-3c48-478f-a396-8ae7ca27bb30"

func mockAnalyticsClusterList() *unstructured.UnstructuredList {
	cr := unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "analytics.apiconnect.ibm.com/v1beta1",
		"kind":       "AnalyticsCluster",
		"metadata": map[string]interface{}{
			"name":      "analytics",
			"namespace": "default",
		},
		"status": map[string]interface{}{
			"versions": map[string]interface{}{
				"reconciled": "10.0.11.0",
			},
			"services": map[string]interface{}{
				"director": "analytics-director",
			},
		},
	}}
	cr.SetUID(types.UID(testA7sUID))
	list := &unstructured.UnstructuredList{}
	list.Items = append(list.Items, cr)
	return list
}

func directorService(ownerUID string) *corev1.Service {
	controller := true
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Name:      "analytics-director",
		Namespace: "default",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "analytics.apiconnect.ibm.com/v1beta1",
			Kind:       "AnalyticsCluster",
			Name:       "analytics",
			UID:        types.UID(ownerUID),
			Controller: &controller,
		}},
	}}
}

// stubClusterLookups replaces the Kubernetes API lookups used by
// findAnalytics with the given custom resource list and clientset for the
// duration of the test.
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

func analyticsTestServer(requests *int) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests++
		switch {
		case strings.HasSuffix(r.URL.Path, "/cloud/clustermgmt/storage/cluster/health"):
			w.Write([]byte(`{"status":"green","number_of_nodes":3,"number_of_data_nodes":3,
"active_primary_shards":3,"active_shards":6,"relocating_shards":0,"initializing_shards":0,
"unassigned_shards":0,"pending_tasks":0}`))
		case strings.HasSuffix(r.URL.Path, "/cloud/dashboards/status"):
			w.Write([]byte(`{"search_time":1,"status_codes":{"total":2,"data":[{"group":"2xx","value":150},{"group":"4xx","value":5}]},
"total_api_calls":{"data":155}}`))
		case strings.HasSuffix(r.URL.Path, "/cloud/clustermgmt/ingestion/node/stats/pipelines"):
			w.Write([]byte(`{"data":{"host":"node1","pipelines":{"offload":{"events":{"in":10,"out":10}},
"storage":{"events":{"in":10,"out":10}},"intake":{"events":{"in":10,"out":10}},
"data-intake":{"events":{"in":10,"out":10}}}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// initAPICallsGauge initializes the gauge that BackgroundFishing would
// normally create, so that findAnalytics can be tested directly.
func initAPICallsGauge() {
	if apiCallsGauge == nil {
		apiCallsGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "apicalls_last_hour_total", Help: "API Calls made"}, []string{"status"})
	}
}

func TestFindAnalytics(t *testing.T) {
	assert := assert.New(t)
	initAPICallsGauge()

	requests := 0
	server := analyticsTestServer(&requests)
	defer server.Close()

	// The director endpoint named in the AnalyticsCluster status is verified
	// against the Service owned by the AnalyticsCluster, then reached through
	// the operator-supplied host override
	stubClusterLookups(t, mockAnalyticsClusterList(), fake.NewSimpleClientset(directorService(testA7sUID)))

	a := Analytics{Config: AnalyticsNetConfig{
		Insecure: true, // accept the test server's self-signed certificate
		Host:     server.URL,
	}}

	err := a.findAnalytics(dynamic.DynamicClient{})
	assert.Empty(err)
	// cluster health, dashboard status and ingestion stats are all gathered
	assert.Equal(3, requests)
	// one series per status code group in the dashboard response
	assert.Equal(2, testutil.CollectAndCount(apiCallsGauge, "apicalls_last_hour_total"))
	assert.Equal(1, testutil.CollectAndCount(clusterStatus, "analytics_cluster_status"))
}

func TestFindAnalyticsRejectsUnverifiedService(t *testing.T) {
	assert := assert.New(t)
	initAPICallsGauge()

	requests := 0
	server := analyticsTestServer(&requests)
	defer server.Close()

	// The Service named in the AnalyticsCluster status exists but is
	// controlled by another object: the analytics client certificate must not
	// be presented to it
	stubClusterLookups(t, mockAnalyticsClusterList(), fake.NewSimpleClientset(directorService("attacker")))

	a := Analytics{Config: AnalyticsNetConfig{
		Insecure: true,
	}}

	rejectedBefore, err := testutil.GatherAndCount(prometheus.DefaultGatherer, "trawler_rejected_endpoints_total")
	assert.Empty(err)
	err = a.findAnalytics(dynamic.DynamicClient{})
	assert.Empty(err)
	assert.Equal(0, requests)
	rejectedAfter, err := testutil.GatherAndCount(prometheus.DefaultGatherer, "trawler_rejected_endpoints_total")
	assert.Empty(err)
	assert.Less(rejectedBefore, rejectedAfter)
}
