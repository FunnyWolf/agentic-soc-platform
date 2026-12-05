from django.contrib.contenttypes.models import ContentType
from django.db.models import Q

from apps.agentic.models import CaseAnalysisJob
from apps.alerts.models import Alert
from apps.artifacts.models import Artifact
from apps.audit.models import AuditLog
from apps.comments.models import Comment
from apps.enrichments.models import Enrichment
from apps.playbooks.models import Playbook, PlaybookRunMessage


def _event(*, event_id, occurred_at, event_type, title, description="", actor="", source=None, evidence=None):
    return {
        "id": event_id,
        "occurred_at": occurred_at.isoformat(),
        "event_type": event_type,
        "title": title,
        "description": description,
        "actor": actor,
        "source": source or {},
        "evidence": evidence or [],
    }


def _user_label(user):
    if user is None:
        return "System"
    return user.get_full_name() or user.username


def build_case_timeline(case):
    events = [
        _event(
            event_id=f"case-created-{case.pk}",
            occurred_at=case.created_at,
            event_type="case_created",
            title="Case created",
            description=case.title,
            source={"resource": "cases", "id": str(case.pk), "label": case.case_id},
        )
    ]

    alerts = list(
        Alert.objects.filter(case=case).prefetch_related("artifacts").order_by("created_at", "id")
    )
    artifacts = {}
    artifact_alerts = {}
    for alert in alerts:
        alert_time = alert.first_seen_time or alert.created_at
        events.append(
            _event(
                event_id=f"alert-{alert.pk}",
                occurred_at=alert_time,
                event_type="alert",
                title=alert.rule_name or alert.title or alert.alert_id,
                description=alert.desc,
                source={"resource": "alerts", "id": str(alert.pk), "label": alert.alert_id},
                evidence=[
                    {"label": "Rule ID", "value": alert.rule_id},
                    {"label": "Source UID", "value": alert.source_uid},
                ],
            )
        )
        for artifact in alert.artifacts.all():
            artifacts[artifact.pk] = artifact
            artifact_alerts.setdefault(artifact.pk, []).append(alert)

    for artifact in artifacts.values():
        linked_alerts = artifact_alerts.get(artifact.pk, [])
        events.append(
            _event(
                event_id=f"artifact-{artifact.pk}",
                occurred_at=artifact.created_at,
                event_type="artifact",
                title=f"{artifact.type}: {artifact.value}",
                description=f"Role: {artifact.role}",
                source={"resource": "artifacts", "id": str(artifact.pk), "label": artifact.artifact_id},
                evidence=[
                    {
                        "label": "Source alert",
                        "value": alert.alert_id,
                        "resource": "alerts",
                        "id": str(alert.pk),
                    }
                    for alert in linked_alerts
                ],
            )
        )

    enrichments = (
        Enrichment.objects.filter(
            Q(case=case) | Q(alert__case=case) | Q(artifact__alerts__case=case)
        )
        .select_related("alert", "artifact")
        .distinct()
        .order_by("created_at", "id")
    )
    for enrichment in enrichments:
        events.append(
            _event(
                event_id=f"enrichment-{enrichment.pk}",
                occurred_at=enrichment.created_at,
                event_type="enrichment",
                title=enrichment.name or enrichment.type,
                description=enrichment.desc or enrichment.value,
                source={
                    "resource": "enrichments",
                    "id": str(enrichment.pk),
                    "label": enrichment.enrichment_id,
                },
                evidence=[
                    {"label": "Provider", "value": enrichment.provider},
                    {"label": "Value", "value": enrichment.value},
                ],
            )
        )

    for job in CaseAnalysisJob.objects.filter(case=case).order_by("created_at", "id"):
        occurred_at = job.completed_at or job.started_at or job.created_at
        report = job.result_json.get("report", {}) if isinstance(job.result_json, dict) else {}
        if not isinstance(report, dict):
            report = {}
        events.append(
            _event(
                event_id=f"analysis-{job.pk}",
                occurred_at=occurred_at,
                event_type="analysis",
                title=f"AI triage: {job.status}",
                description=report.get("digest") or job.error or job.trigger or "",
                source={"resource": "cases", "id": str(case.pk), "label": case.case_id},
                evidence=[
                    {"label": "Provider", "value": job.provider_name},
                    {"label": "Model", "value": job.model_name},
                    {"label": "Verdict", "value": str(report.get("verdict", ""))},
                    {"label": "Severity", "value": str(report.get("severity", ""))},
                ],
            )
        )

    playbooks = Playbook.objects.filter(case=case).select_related(
        "user", "approved_by"
    ).order_by("created_at", "id")
    for playbook in playbooks:
        events.append(
            _event(
                event_id=f"playbook-{playbook.pk}",
                occurred_at=playbook.created_at,
                event_type="playbook",
                title=f"Playbook requested: {playbook.name}",
                description=playbook.remark or playbook.job_status,
                actor=_user_label(playbook.user),
                source={
                    "resource": "playbooks",
                    "id": str(playbook.pk),
                    "label": playbook.playbook_id,
                },
                evidence=[
                    {"label": "Risk", "value": playbook.risk_level},
                    {"label": "Mode", "value": "Dry-run" if playbook.dry_run else "Execution"},
                ],
            )
        )
        if playbook.approved_at:
            events.append(
                _event(
                    event_id=f"playbook-approval-{playbook.pk}",
                    occurred_at=playbook.approved_at,
                    event_type="approval",
                    title=f"Playbook {playbook.job_status.lower()}",
                    description=playbook.approval_note,
                    actor=_user_label(playbook.approved_by),
                    source={
                        "resource": "playbooks",
                        "id": str(playbook.pk),
                        "label": playbook.playbook_id,
                    },
                )
            )

    for message in PlaybookRunMessage.objects.filter(
        playbook_run__case=case
    ).select_related("playbook_run").order_by("created_at", "id"):
        run = message.playbook_run
        events.append(
            _event(
                event_id=f"playbook-message-{message.pk}",
                occurred_at=message.created_at,
                event_type="playbook_message",
                title=f"Playbook: {run.name}",
                description=message.message,
                source={
                    "resource": "playbooks",
                    "id": str(run.pk),
                    "label": run.playbook_id,
                },
            )
        )

    case_content_type = ContentType.objects.get_for_model(case)
    for audit in AuditLog.objects.filter(
        content_type=case_content_type,
        object_id=str(case.pk),
        action="update",
    ).select_related("actor").order_by("created_at", "id"):
        changes = audit.changes or {}
        description = "; ".join(
            f"{field}: {values.get('from', '')} → {values.get('to', '')}"
            for field, values in changes.items()
            if isinstance(values, dict) and field != "investigation_report_ai_json"
        )
        if description:
            events.append(
                _event(
                    event_id=f"case-update-{audit.pk}",
                    occurred_at=audit.created_at,
                    event_type="case_update",
                    title="Case updated",
                    description=description,
                    actor=_user_label(audit.actor),
                    source={"resource": "cases", "id": str(case.pk), "label": case.case_id},
                )
            )

    for comment in Comment.objects.filter(
        content_type=case_content_type,
        object_id=str(case.pk),
    ).select_related("author").order_by("created_at", "id"):
        events.append(
            _event(
                event_id=f"comment-{comment.pk}",
                occurred_at=comment.created_at,
                event_type="comment",
                title="Analyst note",
                description=comment.body,
                actor=_user_label(comment.author),
                source={"resource": "cases", "id": str(case.pk), "label": case.case_id},
            )
        )

    return sorted(events, key=lambda item: (item["occurred_at"], item["id"]), reverse=True)
