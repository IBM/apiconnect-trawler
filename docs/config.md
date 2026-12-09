# Configuring Trawler

Trawler gets its config from a mounted configmap containing config.yaml which looks like this:

```yaml
trawler:
  frequency: 10
  use_kubeconfig: false
prometheus:
  port: 63512 
  enabled: true
logging:
  level: debug
  filters: trawler:trace
  format: pretty
nets:
  # Common certificate configuration:
  # Each net can have an 'insecure' option to control certificate validation
  # When insecure is false (default), certificates are validated using CA certificates
  # When insecure is true, certificate validation is skipped
  datapower:
    enabled: true
    timeout: 5
    namespace: apic-gateway
    insecure: false
  manager:
    enabled: true
    username: trawler-monitor
    namespace: apic-management
  certs:
    enabled: true
```

## General trawler settings:
 - frequency: number of seconds to wait between trawling for metrics
 - use_kubeconfig: use the current kubeconfig from the environment instead looking at _in cluster_ config

### Logging

Customise the level of detail logged by trawler. Trawler uses [alchemy logging](https://github.com/IBM/alchemy-logging) for logging and the parameters here are passed into alog on initialilsation.

 - level: set the logging level (default is info)
 - filters: specify an individual log level for particular logging channels / trawler nets
 - format: (pretty or json) - typically json is used for parsing and pretty is used in development

### Prometheus settings:
The port specified in the prometheus block needs to match the prometheus annotations on the deployed trawler pod for prometheus to discover the metrics exposed.  

## Individual nets
Each of the different areas of metrics is handled by a separate net, which can be enabled/disabled independently.  The configuration for these is in most cases a pointer to the namespace the relevant subsystem is deployed into and credentials to use, however specific details are detailed below.  Passwords are loaded separately from the following values in a kubernetes secret mounted at the default location of `/app/secrets` - which can be overridden using the SECRETS environment variable:

 - datapower_password - password to use with the datapower net for accessing the [DataPower REST management](https://www.ibm.com/support/knowledgecenter/SS9H2Y_7.7.0/com.ibm.dp.doc/restmgtinterface.html) interface. 
 - cloudmanager_password - password to use with the manager net to retreive API Connect usage metrics.

### DataPower net

Sample configuration:

    datapower:
      enabled: true
      timeout: 5
      namespace: apic-gateway
      insecure: false
      api_tests:
          enabled: true
          apis:
            - name: echo
              path: /apic-sre/live/echo?text=trawler
              method: get
              headers: {}

 - timeout: max seconds to wait for responses to DataPower REST calls
 - username: (optional, normally unset) overrides the `username` key of the `trawler-dp-creds` secret. Leave it unset so the username and password are both read from the secret and rotate together. It is only needed if the secret has no `username` key, for example the gateway admin secret, which means using `admin` - avoid this and use a [read-only user](datapower-readonly-user.md). If no username can be found (or the password is missing) the net logs an error, increments the datapower `error_count` and skips the collection cycle without contacting any pod.
 - namespace: (optional) namespace in which datapower is deployed - if not specified trawler will look for `GatewayCluster` resources, and so datapower pods, across all namespaces it has permissions to.
 - insecure: (default false) when set to true, certificate validation will be skipped when making API calls to DataPower REST management interface. Validating the certificate is recommended - see [DataPower pod discovery and recommended configuration](#datapower-pod-discovery-and-recommended-configuration).
 - api_tests: Enable a set of APIs to test invokes against directly on the datapower pods:
   - enabled: true / false (default false)
   - insecure: (default false) when set to true, certificate validation will be skipped when making API calls to DataPower
   - apis: list of APIs to test
     - name: used for the prometheus metric naming (datapower_invoke_api_{name}...)
     - path: full path for the API
     - method: HTTP Method to use
     - headers: map of key/value pairs for any headers required

To provide CA certificates to validate the calls against, set the environment variable DP_CERTS to a path containing a `ca.crt` file containing
a bundle of CA certificates covering for both REST Management and the API invocation.  By default datapower will generate a self-signed certificate within the system for the rest-management interface so configuring this to be a ca signed certificate will require additional configuration.

#### DataPower pod discovery and recommended configuration

On every collection cycle the datapower net connects to the REST management interface (`https://<pod IP>:5554/`) of each gateway pod it discovers, using HTTP Basic authentication with the configured DataPower username and password.

Pods are discovered starting from the `GatewayCluster` resources (in `namespace` if set, otherwise all namespaces trawler can read). For each one, trawler only collects from a Running pod if:

 - it matches the selector of the Service controlled (by UID) by that `GatewayCluster`
 - it is listed in `status.pods` of the `DataPowerService` controlled (by UID) by that `GatewayCluster` - this is written by the operator
 - it is controlled by a `StatefulSet` and is named `<statefulset name>-<ordinal>`

Pods that fail these checks, and gateway clusters where the Service or `DataPowerService` cannot be found or read, are skipped. A warning is logged and `trawler_datapower_rejected_pods_total{namespace,reason}` is incremented, so you can alert on it. Trawler needs `get` and `list` on `datapowerservices` in the `datapower.ibm.com` group for this - the roles in `deployment/` include it, but if you maintain your own RBAC for trawler it must be added, otherwise no gateway pods will be collected. A warning is also logged on every cycle when `insecure` is `true`.

We recommend the following configuration:

1. **Use a read-only DataPower account.** The net only makes `GET` requests (to `mgmt/status/apiconnect/...` and `mgmt/config/apiconnect/APIConnectGatewayService`), so it does not need `admin`. Create a dedicated user with read-only access, and put its name and password in the `username` and `password` keys of the `trawler-dp-creds` secret. See [Creating a read-only DataPower user](datapower-readonly-user.md).
2. **Validate the DataPower certificate (`insecure: false`).**
    - The REST management interface uses a self-signed certificate that DataPower generates within each instance. It is unique per instance and there is no shared CA certificate to load from a secret, so there is nothing for `DP_CERTS` to point at by default.
    - To enable validation, configure the REST management interface on the gateway to present a certificate signed by a CA you control, and put that CA certificate in a `ca.crt` file in the directory named by `DP_CERTS` (typically from a mounted secret). The same bundle is used for `api_tests`.
    - Trawler connects using the pod IP, so the certificate presented must be valid for that IP address (an IP subject alternative name). Pod IPs change, so the certificate may need to be issued dynamically, or the `host` option used for a single gateway endpoint that matches the certificate. Without this, validation will fail and the net will report errors.
    - The shipped sample in `deployment/config.yaml` uses `insecure: true` so that it works without this setup.
3. **Set `namespace`.** Set `namespace` for the datapower net so trawler only looks at the gateway namespace. Without it, trawler looks at every namespace that contains a `GatewayCluster` that its service account can read. Grant trawler's service account only the permissions it needs on that namespace.
4. **Limit who can create workloads in the gateway namespace.** Use namespaced RBAC, and admission policy if you use it, so that only the API Connect operator and administrators can create workloads there, as you would for any namespace running management components.
5. **Rotate the credential** when your security policy requires it, or if you change the DataPower user. Trawler reads the secret on every request, so no restart is needed. See [Secret rotation](secret-rotation-review.md).

### Management net

Sample config:

      manager:
        enabled: true
        grant_type: client_credentials
        secret: trawler-creds
        secret_namespace: apic-monitoring
        max_frequency: 600
        process_org_metrics: false
        namespace: apic

 - grant_type: Type of credentials to use for authentication to the platform API (currently supports password or client_credentials)
 - secret / secret_namespace: Name and namespace of secret containing the credentials 
 - max_frequency: (default 600) number of seconds between queries to the manager. As the majority of these metrics change less frequently this lets you reduce the frequency of calls made to the platform APIs. 
 - process_org_metrics: (default true) - query gateway processing event status for every provider org, in a large environment this will take a long time so you may want to disable it. 
 - namespace: namespace the management subsystem is deployed in

### Analytics net

Sample config:

      analytics:
        enabled: true
        namespace: apic
        insecure: false

 - namespace: namespace the analytics subsystem is deployed in
 - insecure: (default false) when set to true, certificate validation will be skipped when making API calls to the analytics subsystem

The analytics director endpoint is taken from `status.services.director` of the `AnalyticsCluster` resource. Before the analytics client certificate is presented, trawler verifies that the Service named there is controlled (by UID) by that `AnalyticsCluster` - if it is not, the endpoint is not contacted and the `trawler_rejected_endpoints_total` metric is incremented. The `host` setting overrides this and is used as-is.

### Manager net certificate configuration

The manager net uses the `MGMT_CERTS` environment variable to locate certificates for secure communication. This should point to a directory containing the ca certificate for the management subsystem in ca.crt (typically by mounting the management-server secret)
Sample config:

      manager:
        enabled: true
        insecure: false
        # other manager options...

 - insecure: (default false) when set to true, certificate validation will be skipped when making API calls to the management subsystem

The management server endpoint is taken from `status.services.juhu` of the `ManagementCluster` resource. Before the management credentials are sent, trawler verifies that the Service named there is controlled (by UID) by that `ManagementCluster` - if it is not, the endpoint is not contacted and the `trawler_rejected_endpoints_total` metric is incremented. The `MGMT_HOST` environment variable overrides this and is used as-is.

### Analytics net certificate configuration

The analytics net uses the `ANALYTICS_CERTS` environment variable to locate certificates for secure communication. This should point to a directory containing the certificates to communicate with analytics (typically by mounting the analytics-client secret):
 
### Certs net

Sample config:

      certs:
        enabled: true

## Certificate Validation

Trawler uses TLS certificates for secure communication with API Connect components. Each net can be configured with an `insecure` option that controls certificate validation:

```yaml
nets:
  manager:
    insecure: false  # Certificate validation enabled (default)
  analytics:
    insecure: true   # Certificate validation disabled
```

When `insecure` is set to `false` (default), Trawler validates server certificates using CA certificates from the following environment variables:

- `MGMT_CERTS`: Directory containing certificates for the management subsystem
- `ANALYTICS_CERTS`: Directory containing certificates for the analytics subsystem
- `DP_CERTS`: Directory containing ca.crt with CA certificates for the datapower rest management interface and for API invoke tests

These environment variables should point to directories containing the certificates required - for certificate validation they require a `ca.crt` file, for analytics the communication uses mTLS so will require the tls.crt and tls.key to use as the client certificate - these typically point to mounted secrets containing the necessary certificate files.