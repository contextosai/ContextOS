"""Build the local Envoy v3 configuration. The only upstream is contextosd."""


def endpoint(host, port):
    return {"socket_address": {"address": host, "port_value": port}}


def cluster(name, host, port):
    return {"name": name, "connect_timeout": "2s", "type": "STRICT_DNS", "dns_lookup_family": "V4_ONLY",
            "load_assignment": {"cluster_name": name, "endpoints": [
                {"lb_endpoints": [{"endpoint": {"address": endpoint(host, port)}}]}]}}


def configuration(host, runtime_port, listen, port, opa_port):
    auth = "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz"
    body = {"max_request_bytes": 65536, "allow_partial_message": False}
    opa = cluster("opa", "127.0.0.1", opa_port)
    protocol = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
    opa["typed_extension_protocol_options"] = {protocol: {
        "@type": "type.googleapis.com/" + protocol, "explicit_http_config": {"http2_protocol_options": {}}}}
    filters = [
        {"name": "policy.opa", "typed_config": {
            "@type": auth, "failure_mode_allow": False, "transport_api_version": "V3",
            "grpc_service": {"envoy_grpc": {"cluster_name": "opa"}, "timeout": "2s"},
            "allowed_headers": {"patterns": [{"exact": k} for k in ("content-type", "contextos-run-id")]},
            "with_request_body": dict(body, pack_as_bytes=True)}},
        {"name": "policy.contextos", "typed_config": {
            "@type": auth, "failure_mode_allow": False, "with_request_body": body,
            "allowed_headers": {"patterns": [{"exact": k} for k in (
                "content-type", "contextos-run-id", "contextos-executor-generation", "authorization")]},
            "http_service": {"server_uri": {"uri": f"http://{host}:{runtime_port}", "cluster": "runtime",
                                            "timeout": "5s"}, "path_prefix": "/v1/ext-authz"}}},
        {"name": "envoy.filters.http.router", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}]
    route = {"match": {"safe_regex": {"regex": "/v1/runs/[A-Za-z0-9_-]+/tool-calls"}},
             "route": {"cluster": "runtime", "timeout": "10s"}}
    manager = {"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
               "stat_prefix": "contextos", "http_filters": filters, "route_config": {
                   "virtual_hosts": [{"name": "gateway", "domains": ["*"], "routes": [route]}]}}
    listener = {"name": "gateway", "address": endpoint(listen, port), "filter_chains": [
        {"filters": [{"name": "envoy.filters.network.http_connection_manager", "typed_config": manager}]}]}
    return {"static_resources": {"listeners": [listener], "clusters": [opa, cluster("runtime", host, runtime_port)]}}
