"""Chapter 27 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    destination = parameters.get('destination', 'https://approved.example/review')
    parsed = urlsplit(destination)
    host = parsed.hostname or ''
    try:
        ip = ipaddress.ip_address(host)
        public = ip.is_global
    except ValueError:
        public = host == 'approved.example'
    allowed = parsed.scheme == 'https' and host == 'approved.example' and (parsed.port in (None, 443)) and (not parsed.username) and (not parsed.password) and public
    text = parameters.get('text', 'Synthetic contact contact@example.test token=DEMO_SECRET')
    redacted = re.sub('[\\w.+-]+@[\\w.-]+', '[EMAIL]', text)
    redacted = re.sub('(?i)(token|secret|password)\\s*[:=]\\s*[^\\s]+', '[REDACTED]', redacted)
    return result('Destination and redaction policy previewed; no network request or DNS resolution is performed.', {'destination_allowed': allowed, 'redacted_preview': redacted, 'classification': record['data']['classification'], 'network_execution': False, 'dns_rebinding_boundary': 'No outbound fetcher exists; production needs resolver/IP pinning'}, allowed)
