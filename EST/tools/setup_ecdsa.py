"""Provision an independent classical DMS using the ML-DSA STM demo's policies."""
import json
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def setup(base):
    ca = "p256-ec-est-ca"
    dms = "p256-ec-est-dms"
    metadata = {"poc": True, "algorithm": "ECDSA-P256"}

    def api(path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        with urlopen(Request(base.rstrip("/") + "/api/" + path, data=data,
                             headers={"Content-Type": "application/json"}), timeout=30) as res:
            return json.load(res)

    try:
        existing = api("ca/v1/cas/" + ca)
    except HTTPError as exc:
        if exc.code != 404:
            raise
        profile = api("ca/v1/profiles", {"name": "p256-ec-est-device-profile",
                      "validity": {"type": "Duration", "duration": "1h"},
                      "crypto_enforcement": {"enabled": True, "allow_ecdsa_keys": True,
                                             "allowed_ecdsa_key_sizes": [256]}})
        existing = api("ca/v1/cas", {"id": ca, "key_metadata": {"type": "ECDSA", "bits": 256},
                       "subject": {"common_name": "ECDSA P-256 EST CA"}, "profile_id": profile["id"],
                       "ca_expiration": {"type": "Duration", "duration": "24h"}, "metadata": metadata})
    key = existing["certificate"]["key_metadata"]
    if (key["type"], key["bits"]) != ("ECDSA", 256):
        raise ValueError("Existing classical CA does not use P-256")
    settings = {"enrollment_settings": {"protocol": "EST_RFC7030",
                "est_rfc7030_settings": {"auth_mode": "NO_AUTH"},
                "device_provisioning_profile": {"icon": "Cpu", "icon_color": "#355C7D",
                    "metadata": metadata, "tags": ["classic", "est", "p256"]},
                "enrollment_ca": ca, "registration_mode": "JITP", "enable_replaceable_enrollment": True,
                "verify_csr_signature": True}, "issuance_profile_id": existing["profile_id"],
                "reenrollment_settings": {"additional_validation_cas": [], "reenrollment_delta": "1m",
                    "enable_expired_renewal": True, "preventive_delta": "10m", "critical_delta": "5m"},
                "ca_distribution_settings": {"include_enrollment_ca": True}}
    candidates = api("dmsmanager/v1/dms?filter=id%5Beq%5D" + dms)["list"]
    configured = next((item for item in candidates if item["id"] == dms), None)
    if configured is None:
        configured = api("dmsmanager/v1/dms", {"id": dms, "name": "ECDSA P-256 EST STM Test",
                         "metadata": metadata, "settings": settings})
    enrollment = configured["settings"]["enrollment_settings"]
    if (any(enrollment.get(k) != settings["enrollment_settings"][k] for k in
            ("protocol", "registration_mode", "enrollment_ca", "verify_csr_signature",
             "enable_replaceable_enrollment"))
            or enrollment["est_rfc7030_settings"]["auth_mode"] != "NO_AUTH"
            or configured["settings"]["issuance_profile_id"] != existing["profile_id"]
            or not configured["settings"]["ca_distribution_settings"]["include_enrollment_ca"]):
        raise ValueError("Existing classical DMS does not match the demo enrollment settings")
    print(f"Ready: CA {ca}, DMS {dms}")


if __name__ == "__main__":
    setup(sys.argv[1])
