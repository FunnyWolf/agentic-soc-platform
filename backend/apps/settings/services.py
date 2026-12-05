import logging

import httpx
from pycti import OpenCTIApiClient

logger = logging.getLogger(__name__)


def _chat_completions_url(base_url):
    normalized = base_url.rstrip("/")
    if normalized.endswith("/chat/completions"):
        return normalized
    return f"{normalized}/chat/completions"


def _redact(value, secrets):
    redacted = str(value)
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "***")
    return redacted


def test_llm_provider(config):
    api_key = (config.get("api_key") or "").strip()
    base_url = (config.get("base_url") or "").strip()
    model = (config.get("model") or "").strip()
    proxy = (config.get("proxy") or "").strip()

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "Reply with exactly: OK"}],
        "temperature": 0,
        "max_tokens": 8,
    }
    client_kwargs = {"trust_env": False}
    if proxy:
        client_kwargs["proxy"] = proxy
    try:
        with httpx.Client(**client_kwargs) as client:
            response = client.post(_chat_completions_url(base_url), headers=headers, json=payload)
        if response.is_success:
            data = response.json()
            content = ""
            choices = data.get("choices") if isinstance(data, dict) else None
            if choices and isinstance(choices, list):
                message = (choices[0] or {}).get("message") or {}
                content = str(message.get("content") or "")
            return {
                "success": True,
                "detail": "LLM provider responded successfully.",
                "response_preview": content[:200],
            }

        return {
            "success": False,
            "detail": f"LLM provider test failed with HTTP {response.status_code}.",
            "response_preview": _redact(response.text, [api_key])[:500],
        }
    except Exception:
        logger.exception("LLM provider test failed")
        return {
            "success": False,
            "detail": "LLM provider test failed due to a connection error.",
            "response_preview": "",
        }


def test_alienvault_otx_config(config):
    api_key = (config.get("api_key") or "").strip()
    base_url = (config.get("base_url") or "").strip().rstrip("/")
    proxy = (config.get("proxy") or "").strip()

    if not api_key:
        return {
            "success": False,
            "detail": "AlienVault OTX API key is not configured.",
            "response_preview": "",
        }

    headers = {
        "accept": "application/json",
        "X-OTX-API-KEY": api_key,
    }
    client_kwargs = {"trust_env": False}
    if proxy:
        client_kwargs["proxy"] = proxy
    try:
        with httpx.Client(**client_kwargs) as client:
            response = client.get(f"{base_url}/user/me", headers=headers)
        if response.is_success:
            return {
                "success": True,
                "detail": "AlienVault OTX authentication succeeded.",
                "response_preview": response.text[:500],
            }
        return {
            "success": False,
            "detail": f"AlienVault OTX test failed with HTTP {response.status_code}.",
            "response_preview": _redact(response.text, [api_key])[:500],
        }
    except Exception:
        logger.exception("AlienVault OTX configuration test failed")
        return {
            "success": False,
            "detail": "AlienVault OTX test failed due to a connection error.",
            "response_preview": "",
        }


def test_opencti_config(config):
    token = (config.get("token") or "").strip()
    url = (config.get("url") or "").strip().rstrip("/")
    proxy = (config.get("proxy") or "").strip()
    ssl_verify = bool(config.get("ssl_verify"))

    if not url:
        return {
            "success": False,
            "detail": "OpenCTI URL is not configured.",
            "response_preview": "",
        }
    if not token:
        return {
            "success": False,
            "detail": "OpenCTI API token is not configured.",
            "response_preview": "",
        }

    proxies = {"http": proxy, "https": proxy} if proxy else None
    try:
        client = OpenCTIApiClient(
            url,
            token,
            log_level="error",
            ssl_verify=ssl_verify,
            proxies=proxies,
            perform_health_check=True,
            provider="AspOpenCTITest/1.0",
        )
        indicators = client.indicator.list(first=1)
        observables = client.stix_cyber_observable.list(first=1)
        preview = {
            "indicator_sample_count": len(indicators or []),
            "observable_sample_count": len(observables or []),
        }
        if indicators:
            preview["indicator_sample"] = {
                "id": indicators[0].get("id"),
                "name": indicators[0].get("name"),
                "entity_type": indicators[0].get("entity_type"),
            }
        if observables:
            preview["observable_sample"] = {
                "id": observables[0].get("id"),
                "value": observables[0].get("observable_value") or observables[0].get("value"),
                "entity_type": observables[0].get("entity_type"),
            }
        return {
            "success": True,
            "detail": "OpenCTI responded successfully.",
            "response_preview": str(preview)[:500],
        }
    except Exception:
        logger.exception("OpenCTI configuration test failed")
        return {
            "success": False,
            "detail": "OpenCTI test failed due to a connection error.",
            "response_preview": "",
        }


def test_abuseipdb_config(config):
    api_key = (config.get("api_key") or "").strip()
    proxy = (config.get("proxy") or "").strip()
    if not api_key:
        return {
            "success": False,
            "detail": "AbuseIPDB API key is not configured.",
            "response_preview": "",
        }

    client_kwargs = {"trust_env": False}
    if proxy:
        client_kwargs["proxy"] = proxy
    try:
        with httpx.Client(**client_kwargs) as client:
            response = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Accept": "application/json", "Key": api_key},
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90},
            )
        if response.is_success:
            data = response.json().get("data", {})
            preview = {
                "ip_address": data.get("ipAddress"),
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
            }
            return {
                "success": True,
                "detail": "AbuseIPDB authentication succeeded.",
                "response_preview": str(preview)[:500],
            }
        return {
            "success": False,
            "detail": f"AbuseIPDB test failed with HTTP {response.status_code}.",
            "response_preview": _redact(response.text, [api_key])[:500],
        }
    except Exception:
        logger.exception("AbuseIPDB configuration test failed")
        return {
            "success": False,
            "detail": "AbuseIPDB test failed due to a connection error.",
            "response_preview": "",
        }


def test_splunk_config(config):
    import splunklib.client

    password = config.get("password") or ""
    try:
        service = splunklib.client.connect(
            host=config.get("host"),
            port=config.get("port"),
            username=config.get("username"),
            password=password,
            scheme=config.get("scheme") or "https",
            verify=bool(config.get("verify")),
        )
        info = service.info
        return {
            "success": True,
            "detail": "Splunk responded successfully.",
            "response_preview": str({key: info.get(key) for key in ("serverName", "version", "guid")})[:500],
        }
    except Exception:
        logger.exception("Splunk configuration test failed")
        return {
            "success": False,
            "detail": "Splunk test failed due to a connection error.",
            "response_preview": "",
        }


def test_elk_config(config):
    from elasticsearch import Elasticsearch

    api_key = config.get("api_key") or ""
    try:
        client = Elasticsearch(
            (config.get("host") or "").rstrip("/"),
            api_key=api_key,
            verify_certs=bool(config.get("verify_certs")),
        )
        info = client.info()
        action_index = str(config.get("action_index") or "").strip()
        index_readable = None
        if action_index:
            try:
                client.search(
                    index=action_index,
                    query={"match_all": {}},
                    size=0,
                    track_total_hits=False,
                )
            except Exception as exc:
                status_code = getattr(getattr(exc, "meta", None), "status", None)
                if status_code == 404:
                    detail = "ELK responded, but no indices matched the configured action index."
                elif status_code == 403:
                    detail = "ELK responded, but the API key cannot search the configured action index."
                else:
                    detail = "ELK responded, but the configured action index could not be searched."
                return {"success": False, "detail": detail, "response_preview": ""}
            index_readable = True

        preview = {
            "cluster_name": info.get("cluster_name"),
            "version": (info.get("version") or {}).get("number") if isinstance(info.get("version"), dict) else "",
        }
        if index_readable is not None:
            preview["action_index_readable"] = index_readable
        return {
            "success": True,
            "detail": "ELK and the configured action index responded successfully.",
            "response_preview": str(preview)[:500],
        }
    except Exception:
        logger.exception("ELK configuration test failed")
        return {
            "success": False,
            "detail": "ELK test failed due to a connection error.",
            "response_preview": "",
        }
