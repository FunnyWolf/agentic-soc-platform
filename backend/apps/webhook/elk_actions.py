import json
import logging
from dataclasses import dataclass
from datetime import UTC, timedelta

from django.utils import timezone

from apps.settings.models import SiemElkActionCheckpoint
from apps.settings.runtime_config import get_elk_config, invalidate
from apps.webhook.service import handle_kibana_webhook
from integrations.siem.clients import get_elk_client

logger = logging.getLogger(__name__)

ELK_CLIENT_CONFIG_FIELDS = ("host", "api_key", "verify_certs")
ELASTIC_SECURITY_ALERT_STREAM = "ELASTIC-SECURITY-ALERTS"
ELK_CHECKPOINT_OVERLAP = timedelta(minutes=5)
ELK_PIT_KEEP_ALIVE = "5m"


@dataclass
class ProcessResult:
    actions: int = 0
    sent: int = 0
    skipped: int = 0


def format_es_time(value):
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_elastic_security_alert_doc(action_data):
    """Return True if document matches an Elastic Security alert (.alerts-security.alerts-*)."""
    if not isinstance(action_data, dict):
        return False
    if isinstance(action_data.get("context"), dict) and "hits" in action_data["context"]:
        return False
    if "kibana.alert.rule.name" in action_data or "signal.rule.name" in action_data:
        return True
    kibana_section = action_data.get("kibana")
    if isinstance(kibana_section, dict) and isinstance(kibana_section.get("alert"), dict):
        return True
    signal_section = action_data.get("signal")
    if isinstance(signal_section, dict) and isinstance(signal_section.get("rule"), dict):
        return True
    return False


class ELKActionProcessor:
    def __init__(self, *, elk_client=None, index_name=None, interval_seconds=None, size=None):
        config = self.load_config()
        self.elk_client = elk_client
        self.index_name_override = index_name
        self.interval_seconds_override = interval_seconds
        self.size_override = size
        self.index_name = index_name if index_name is not None else config["action_index"]
        self.interval_seconds = interval_seconds if interval_seconds is not None else config["action_poll_interval_seconds"]
        self.size = size if size is not None else config["action_size"]
        self.elk_client_config = self.client_config(config)

    @staticmethod
    def load_config():
        invalidate("elk")
        return get_elk_config()

    @staticmethod
    def client_config(config):
        return tuple(config[field] for field in ELK_CLIENT_CONFIG_FIELDS)

    @staticmethod
    def parse_hits(hits):
        if isinstance(hits, str):
            hits = json.loads(hits)
        if isinstance(hits, dict):
            return [hits]
        return hits if isinstance(hits, list) else []

    def refresh_config(self):
        config = self.load_config()
        elk_client_config = self.client_config(config)
        if self.elk_client is None and elk_client_config != self.elk_client_config:
            get_elk_client.cache_clear()
        self.elk_client_config = elk_client_config
        if self.index_name_override is None:
            self.index_name = config["action_index"]
        if self.interval_seconds_override is None:
            self.interval_seconds = config["action_poll_interval_seconds"]
        if self.size_override is None:
            self.size = config["action_size"]
        return config

    def process_once(self, *, start_time=None, end_time=None):
        config = self.refresh_config()
        current_time = end_time or timezone.now()
        if not config["process_alert_from_index_enabled"]:
            logger.info("ELK Process Alert From Index is disabled; skipping poll")
            return ProcessResult()

        checkpoint, _ = SiemElkActionCheckpoint.objects.get_or_create(
            host=config["host"],
            index_name=self.index_name,
        )
        if start_time is not None:
            query_start_time = start_time
        elif checkpoint.last_completed_at is not None:
            query_start_time = checkpoint.last_completed_at - ELK_CHECKPOINT_OVERLAP
        else:
            query_start_time = current_time - timedelta(seconds=self.interval_seconds)

        query_body = {
            "bool": {
                "must": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": format_es_time(query_start_time),
                                "lt": format_es_time(current_time),
                            }
                        }
                    }
                ]
            }
        }

        elk_client = self.elk_client or get_elk_client()
        result = ProcessResult()
        if callable(getattr(elk_client, "open_point_in_time", None)):
            self._process_with_point_in_time(elk_client, query_body, result)
        else:
            response = elk_client.search(
                index=self.index_name,
                query=query_body,
                size=self.size,
                sort=[{"@timestamp": {"order": "asc"}}],
            )
            self._process_hits(response.get("hits", {}).get("hits", []), result)

        checkpoint.last_completed_at = current_time
        checkpoint.save(update_fields=["last_completed_at", "updated_at"])
        return result

    def _process_with_point_in_time(self, elk_client, query_body, result):
        pit_response = elk_client.open_point_in_time(
            index=self.index_name,
            keep_alive=ELK_PIT_KEEP_ALIVE,
        )
        pit_id = pit_response.get("id") or pit_response.get("pit_id")
        if not pit_id:
            raise RuntimeError("ELK did not return a point-in-time ID.")

        search_after = None
        try:
            while True:
                search_kwargs = {
                    "pit": {"id": pit_id, "keep_alive": ELK_PIT_KEEP_ALIVE},
                    "query": query_body,
                    "size": self.size,
                    "sort": [
                        {"@timestamp": {"order": "asc"}},
                        {"_shard_doc": {"order": "asc"}},
                    ],
                }
                if search_after is not None:
                    search_kwargs["search_after"] = search_after

                response = elk_client.search(**search_kwargs)
                pit_id = response.get("pit_id") or pit_id
                hits = response.get("hits", {}).get("hits", [])
                self._process_hits(hits, result)
                if len(hits) < self.size:
                    break

                search_after = hits[-1].get("sort") if hits and isinstance(hits[-1], dict) else None
                if not search_after:
                    raise RuntimeError("ELK search page is missing sort values; checkpoint was not advanced.")
        finally:
            try:
                elk_client.close_point_in_time(id=pit_id)
            except Exception:
                logger.warning("Failed to close ELK point-in-time search", exc_info=True)

    def _process_hits(self, hits, result):
        for action_hit in hits:
            result.actions += 1
            action_source = action_hit.get("_source") if isinstance(action_hit, dict) else None
            action_source = dict(action_source) if isinstance(action_source, dict) else {}
            if isinstance(action_hit, dict) and action_hit.get("_id"):
                action_source.setdefault("_id", action_hit["_id"])
            sent, skipped = self.process_action(action_source)
            result.sent += sent
            result.skipped += skipped

    def process_action(self, action_data):
        if _is_elastic_security_alert_doc(action_data):
            webhook_result = handle_kibana_webhook(
                {
                    "rule": {"name": ELASTIC_SECURITY_ALERT_STREAM},
                    "context": {"hits": [{"_source": action_data}]},
                }
            )
            return webhook_result.sent, webhook_result.skipped

        rule_name = action_data.get("rule", {}).get("name") if isinstance(action_data.get("rule"), dict) else ""
        if not rule_name:
            logger.warning("ELK action missing rule.name; skipping")
            return 0, 1
        try:
            hits = self.parse_hits(
                action_data.get("context", {}).get("hits", []) if isinstance(action_data.get("context"), dict) else []
            )
        except json.JSONDecodeError:
            logger.warning("ELK action %s has invalid JSON context.hits; skipping", rule_name)
            return 0, 1
        if not hits:
            logger.warning("ELK action %s has no context.hits; skipping", rule_name)
            return 0, 1

        webhook_result = handle_kibana_webhook({"rule": {"name": rule_name}, "context": {"hits": hits}})
        return webhook_result.sent, webhook_result.skipped
