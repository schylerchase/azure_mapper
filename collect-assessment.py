"""Read native Azure assessments for one subscription using the signed-in Azure CLI."""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def az(*args):
    launcher = ["az"]
    if os.name == "nt":
        cli_path = shutil.which("az")
        if not cli_path:
            raise RuntimeError("Azure CLI is unavailable")
        runtime = os.path.join(os.path.dirname(cli_path), "..", "python.exe")
        if not os.path.isfile(runtime):
            raise RuntimeError("Azure CLI Python runtime unavailable")
        launcher = [runtime, "-Im", "azure.cli"]
    command = [*launcher, *args, "--only-show-errors", "--output", "json"]
    for attempt in range(3):
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if result.returncode == 0:
            return json.loads(result.stdout)
        detail = result.stderr.lower()
        if re.search(r"forbidden|authorizationfailed|unauthorized|accessdenied|\b40[13]\b", detail):
            raise RuntimeError("403 denied")
        if not re.search(r"throttl|too many requests|\b(429|50[0234])\b", detail):
            raise RuntimeError("Azure CLI request failed")
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise RuntimeError("Transient request failed after three attempts")


def trusted(endpoint, url):
    home, target = urlsplit(endpoint), urlsplit(url)
    return target.scheme == "https" and home.netloc == target.netloc and not target.username and not target.fragment


def read_pages(request, endpoint, scope, source, path, method="GET", body=None, single=False):
    read = {"source": source, "scope": scope, "status": "complete", "records": [], "time": now()}
    url, visited = endpoint + path, set()
    try:
        while url:
            same_query = urlsplit(url).path.casefold() == urlsplit(endpoint + path).path.casefold()
            if not trusted(endpoint, url) or url in visited or (method == "POST" and not same_query):
                raise RuntimeError("Invalid continuation link")
            page = request(method, url, body)
            rows = [page] if single else page.get("value", page.get("data"))
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise ValueError("Invalid Azure response")
            read["records"].extend(rows)
            visited.add(url)
            url = None if single else page.get("@odata.nextLink") or page.get("nextLink")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, TypeError, AttributeError) as error:
        read["status"] = "partial" if visited else ("denied" if "403" in str(error) else "unavailable")
        read["reason"] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    read["time"] = now()
    return read


def collect(subscription):
    selection = ["--subscription", subscription] if subscription else []
    account = az("account", "show", *selection)
    sub = str(uuid.UUID(account["id"]))
    tenant = str(uuid.UUID(account["tenantId"]))
    cloud = az("cloud", "show", "--name", account["environmentName"])
    endpoint = cloud["endpoints"]["resourceManager"].rstrip("/")
    if not trusted(endpoint, endpoint):
        raise ValueError("Invalid Resource Manager endpoint")
    scope = "/subscriptions/" + sub
    def request(method, url, body):
        args = ["rest", "--subscription", sub, "--method", method, "--url", url,
                "--resource", cloud["endpoints"].get("activeDirectoryResourceId") or endpoint]
        if body is not None:
            args.extend(["--body", json.dumps(body)])
        return az(*args)
    def fetch(source, path, method="GET", body=None):
        return read_pages(request, endpoint, scope, source, path, method, body)
    policy = fetch("policy", scope + "/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$expand=PolicyEvaluationDetails", "POST")
    reads = [policy, fetch("defender", scope + "/providers/Microsoft.Security/assessments?api-version=2020-01-01"),
             fetch("storage", scope + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01"),
             fetch("exemptions", scope + "/providers/Microsoft.Authorization/policyExemptions?api-version=2022-07-01-preview")]
    ancestry = {"subscriptions": [sub], "query": "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project id, ancestors=properties.managementGroupAncestorsChain"}
    reads.append(fetch("ancestry", "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", "POST", ancestry))
    storage = next(read for read in reads if read["source"] == "storage")
    for account_row in storage["records"]:
        resource = account_row.get("id", "")
        if not isinstance(resource, str) or not re.fullmatch(re.escape(scope)+r"/resourceGroups/[^/?#]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]+",resource,re.I):
            continue
        if "privateEndpointConnections" not in (account_row.get("properties") or {}):
            reads.append(read_pages(request, endpoint, resource, "storage", resource+"?api-version=2023-05-01", single=True))
    reads.extend(read_references(policy, request, endpoint))
    return {"format": "azure-assessment", "version": 1, "id": str(uuid.uuid4()), "capturedAt": now(),
            "tenantId": tenant, "cloud": cloud["name"], "scope": scope, "reads": reads}


def read_references(policy, request, endpoint):
    refs = {}
    fields = [("policyAssignmentId", "assignments", "policyAssignments", "2023-04-01"),
              ("policyDefinitionId", "definitions", "policyDefinitions", "2023-04-01"),
              ("policySetDefinitionId", "initiatives", "policySetDefinitions", "2023-04-01"),
              ("policyExemptionIds", "exemptions", "policyExemptions", "2022-07-01-preview")]
    for row in policy["records"]:
        for field, source, kind, version in fields:
            ids = row.get(field) or []
            for arm_id in ([ids] if isinstance(ids, str) else ids):
                if isinstance(arm_id, str) and re.fullmatch(r"/[\w./() -]*providers/Microsoft.Authorization/"+kind+r"/[\w.() -]+", arm_id, re.I):
                    refs[arm_id.lower()] = (source, arm_id, version)
    return [read_pages(request, endpoint, rid, src, rid+"?api-version="+ver, single=True) for src, rid, ver in refs.values()]


def main(directory, subscription=""):
    output = collect(subscription)
    os.makedirs(directory, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=directory, delete=False) as handle:
        temporary = handle.name
        try:
            json.dump(output, handle, separators=(",", ":"))
            handle.close()
            os.replace(temporary, os.path.join(directory, "assessment-evidence.json"))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


if __name__ == "__main__":
    main(*sys.argv[1:])
