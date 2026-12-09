# Creating a read-only DataPower user for trawler

The datapower net only reads: it makes `GET` requests to `mgmt/status/apiconnect/...` and `mgmt/config/apiconnect/APIConnectGatewayService` on the DataPower REST management interface (port 5554). It does not need the `admin` account, and a dedicated read-only user is recommended (see [DataPower pod discovery and recommended configuration](config.md#datapower-pod-discovery-and-recommended-configuration)).

This page describes how to create such a user on an API Connect gateway deployed with the API Connect and DataPower operators (Kubernetes or OpenShift). You need permission to edit the `GatewayCluster` resource and create secrets and config maps in the gateway namespace.

> The steps below were tested on an API Connect gateway running DataPower 10.6.6 (API Connect 10.0.11). Check the user using [Verify the user](#4-verify-the-user) before pointing trawler at it, and widen the access policy only as far as needed if requests are refused.

In outline you will:

1. create a secret holding the new user's password
2. create a DataPower user group with a read-only access profile
3. ask the operator to create the user in that group
4. verify the user, then switch trawler to it

The examples use the namespace `apic-gateway`, a gateway cluster named `gw` and a user named `trawler-monitor` - replace them with your own.

## 1. Create the password secret

The operator reads the user's password from a secret in the gateway namespace. Generate a long random password and keep a copy for trawler's own secret in step 5.

```sh
PASSWORD=$(openssl rand -base64 32)
kubectl -n apic-gateway create secret generic trawler-dp-user \
  --from-literal=password="$PASSWORD"
```

## 2. Define a read-only user group

DataPower user groups live in the `default` domain. Put the definition in a config map, in a key ending `.cfg`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: trawler-readonly-config
  namespace: apic-gateway
data:
  trawler-readonly.cfg: |
    top; configure terminal;

    usergroup "trawler-readonly"
      summary "Read-only access for trawler"
      access-policy */apiconnect/*?Access=r
    exit
```

Each `access-policy` has the form `address/domain/resource?Access=permission`. This one allows read (`r`) on every resource in the `apiconnect` domain, from any address, and nothing else. The permissions are `r`ead, `w`rite, `a`dd, `d`elete and e`x`ecute, so do not add any except `r`. The user cannot access the `default` domain at all.

## 3. Create the user through the operator

On the `GatewayCluster`, add the config map to the `default` domain and add the user with `dataPowerServiceSpecOverride`:

```sh
kubectl -n apic-gateway edit gatewaycluster gw
```

```yaml
spec:
  additionalDomainConfig:
    - name: default
      dpApp:
        config:
          - trawler-readonly-config
  dataPowerServiceSpecOverride:
    users:
      - name: admin
        accessLevel: privileged
        passwordSecret: <your existing gateway admin secret>
      - name: trawler-monitor
        accessLevel: group-defined
        group: trawler-readonly
        passwordSecret: trawler-dp-user
```

Things to check:

- If your `GatewayCluster` already has `additionalDomainConfig`, add to the list rather than replacing it. If you use the top-level `APIConnectCluster` resource, these go under `spec.gateway`.
- Include the existing `admin` entry. The operator creates it from the gateway admin secret, and an override of a list may replace the list rather than add to it. Copy the current entry from the `DataPowerService` first:

    ```sh
    kubectl -n apic-gateway get datapowerservice -o jsonpath='{.items[*].spec.users}'
    ```

- Changing these properties makes the operator update the `DataPowerService`, which rolls the gateway pods. Do this in a maintenance window, as you would for any gateway configuration change.

When the pods are back, confirm the user was created:

```sh
kubectl -n apic-gateway get datapowerservice -o jsonpath='{.items[*].spec.users}'
```

## 4. Verify the user

Forward the REST management port of one gateway pod and call the endpoints trawler uses:

```sh
kubectl -n apic-gateway port-forward pod/gw-0 5554:5554 &

# Every request should return 200
for path in \
  status/apiconnect/TCPSummary \
  status/apiconnect/FirmwareVersion3 \
  status/apiconnect/LogTargetStatus \
  status/apiconnect/AnalyticsEndpointStatus2 \
  status/apiconnect/GatewayPeeringStatus \
  status/apiconnect/OpenTelemetryExporterStatus \
  status/apiconnect/APIDocumentCachingSummary \
  status/apiconnect/ObjectInstanceCounts \
  config/apiconnect/APIConnectGatewayService; do
  printf '%s ' "$path"
  curl -sk -o /dev/null -w '%{http_code}\n' -u "trawler-monitor:$PASSWORD" \
    "https://localhost:5554/mgmt/$path"
done

# Should be refused (403) - the user cannot run actions or change configuration
curl -sk -o /dev/null -w '%{http_code}\n' -u "trawler-monitor:$PASSWORD" \
  -X POST https://localhost:5554/mgmt/actionqueue/apiconnect \
  -d '{"SaveConfig": {}}'
```

`-k` is used only because the gateway presents a self-signed certificate, and only against a forwarded `localhost` port.

On the tested gateway the reads returned `200` and the action returned `403`. Requests to the `default` domain, and requests with a wrong password, return `401`.

If a read is refused, the access policy is too narrow. Try `*/*/*?Access=r` (still read-only) and check the endpoints listed in [`datapower.go`](../nets/datapower/datapower.go). If the action is not refused, stop and review the access policy before continuing.

## 5. Switch trawler to the new user

Update the secret trawler mounts at `DP_CREDS` (`trawler-dp-creds`):

```sh
kubectl -n <trawler namespace> create secret generic trawler-dp-creds \
  --from-literal=username=trawler-monitor \
  --from-literal=password="$PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -
```

Trawler reads both the username and the password from this secret, so no `username` is needed in the trawler config. (The gateway admin secret holds only a password, which is why older configs set `username: admin`.) A `nets.datapower.username` in the config takes priority over the secret, so remove it if your config has one:

```yaml
nets:
  datapower:
    # username: admin   <- remove
```

Trawler picks up the new password on the next request - see [Secret rotation](secret-rotation-review.md). Once metrics are flowing, confirm no 401 or 403 errors are logged by the datapower net.

## References

- [DataPowerService `users`](https://www.ibm.com/docs/en/datapower-operator/1.17.0?topic=spec-users) (DataPower Operator)
- [Overriding DataPowerService spec properties](https://www.ibm.com/docs/en/api-connect/software?topic=subsystem-overriding-datapowerservice-spec-properties) and [Customizing a DataPower API Gateway deployment](https://www.ibm.com/docs/en/api-connect/software/12.1.1?topic=subsystem-customizing-datapower-api-gateway-deployment) (API Connect)
- [User groups](https://www.ibm.com/docs/en/datapower-gateway/11.0.0?topic=administration-user-groups) and [`access-policy`](https://www.ibm.com/docs/en/datapower-gateway/10.6.x?topic=ugc-access-policy) (DataPower Gateway)
- [`rest-mgmt`](https://www.ibm.com/docs/en/datapower-gateway/10.5.0?topic=commands-rest-mgmt) (DataPower Gateway)
