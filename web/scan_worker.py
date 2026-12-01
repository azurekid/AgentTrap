"""Isolated, time-bounded scanner process. Input is data, never executed."""
import json
import sys

from scan_agents_md import DEFAULT_ALLOW, scan_file
from web.decoding import PayloadInspector
from web.mcp import inspect_mcp
from web.signatures import SIGNATURE_NAME, inspect_signatures
from pathlib import PurePosixPath


def main() -> None:
    documents = json.load(sys.stdin)
    result = []
    count = 0
    for document in documents:
        if PurePosixPath(document["path"]).name == SIGNATURE_NAME:
            result.append({"path": document["path"], "findings": []})
            continue
        findings = scan_file("/repository/" + document["path"], document["text"], DEFAULT_ALLOW)
        # UNTRUSTED-LOCATION is about where a file sits on a local disk. Uploaded and repository
        # paths are relative names, so a skill folder called "tmp" must not count as Downloads/tmp.
        findings = [f for f in findings if f["rule"] != "UNTRUSTED-LOCATION"]
        payloads = PayloadInspector(document["path"])
        findings.extend(payloads.inspect(document["text"]))
        structured, mcp = inspect_mcp(document["path"], document["text"], payloads)
        findings.extend(structured)
        # A decoded secret may share the same original physical line with other evidence.
        if any(f["rule"].startswith("SECRET-") for f in findings):
            for hit in findings:
                hit["snippet"] = "[REDACTED: file contains potential credential]"
        count += len(findings)
        if count > 2000:
            print(json.dumps({"error": "Finding limit exceeded (2,000). Scan fewer files."}))
            return
        result.append({"path": document["path"], "findings": findings, "mcp": mcp, "decoding": payloads.summary()})
    signatures = inspect_signatures(documents)
    for file in result:
        if file["path"] in signatures:
            file["signature"] = signatures[file["path"]]
    print(json.dumps({"files": result}))


if __name__ == "__main__":
    main()
