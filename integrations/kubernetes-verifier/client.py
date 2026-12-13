"""Small callback for contextos.client.Run.maintain_workload."""
import http.client
import json
import ssl


def verifier(host, port, ca, cert, key, pod, run_id):
    """Call with no arguments for admission and with the current status for renewal."""
    def obtain(status=None):
        context = ssl.create_default_context(cafile=ca)
        context.load_cert_chain(cert, key)
        request = {"pod": pod, "run_id": run_id}
        if status is not None:
            request["renew_from"] = status
        conn = http.client.HTTPSConnection(host, port, context=context, timeout=12)
        try:
            conn.request("POST", "/v1/proofs", json.dumps(request), {"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"workload verifier returned HTTP {response.status}")
            return json.loads(response.read(65536))
        finally:
            conn.close()
    return obtain
