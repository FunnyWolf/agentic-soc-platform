from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.permissions import ROLE_USER, set_user_role
from apps.agentic.models import AgenticJobStatus, CaseAnalysisJob
from apps.alerts.models import Alert
from apps.artifacts.models import Artifact
from apps.audit.context import audit_actor
from apps.cases.models import Case
from apps.comments.models import Comment
from apps.enrichments.models import Enrichment, EnrichmentProvider, EnrichmentType
from apps.playbooks.models import Playbook, PlaybookJobStatus, PlaybookRunMessage


class CaseTimelineTests(TestCase):
    def setUp(self):
        self.analyst = get_user_model().objects.create_user(
            username="timeline_analyst",
            password="password",
        )
        set_user_role(self.analyst, ROLE_USER)
        self.case = Case.objects.create(title="Suspicious process execution")
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)

    def test_timeline_returns_case_events_with_links_to_source_evidence(self):
        alert = Alert.objects.create(
            case=self.case,
            title="PowerShell execution",
            rule_id="100001",
            rule_name="Suspicious PowerShell",
            source_uid="wazuh-evt-1",
        )
        artifact = Artifact.objects.create(
            name="Process Name",
            type="Process Name",
            role="Related",
            value="powershell.exe",
        )
        alert.artifacts.add(artifact)
        Enrichment.objects.create(
            case=self.case,
            alert=alert,
            artifact=artifact,
            name="Threat lookup",
            type=EnrichmentType.THREAT_INTELLIGENCE,
            provider=EnrichmentProvider.MANUAL,
            value="powershell.exe",
            desc="No external reputation result",
        )
        CaseAnalysisJob.objects.create(
            case=self.case,
            status=AgenticJobStatus.SUCCESS,
            trigger="webhook",
            completed_at=timezone.now(),
        )
        playbook = Playbook.objects.create(
            case=self.case,
            name="Investigation",
            dry_run=True,
            job_status=PlaybookJobStatus.SIMULATED,
        )
        PlaybookRunMessage.objects.create(
            playbook_run=playbook,
            sequence=1,
            message="No actions were executed.",
        )
        content_type = ContentType.objects.get_for_model(Case)
        Comment.objects.create(
            content_type=content_type,
            object_id=str(self.case.pk),
            author=self.analyst,
            body="Analyst confirmed the evidence source.",
        )
        with audit_actor(self.analyst):
            self.case.description = "Analyst reviewed the source event"
            self.case.save(update_fields=["description", "updated_at"])

        response = self.client.get(f"/api/cases/{self.case.pk}/timeline/")

        self.assertEqual(response.status_code, 200)
        event_types = {event["event_type"] for event in response.data}
        self.assertTrue({
            "case_created",
            "alert",
            "artifact",
            "enrichment",
            "analysis",
            "playbook",
            "playbook_message",
            "case_update",
            "comment",
        }.issubset(event_types))
        alert_event = next(event for event in response.data if event["event_type"] == "alert")
        self.assertEqual(alert_event["source"]["id"], str(alert.pk))
        artifact_event = next(event for event in response.data if event["event_type"] == "artifact")
        self.assertEqual(artifact_event["evidence"][0]["id"], str(alert.pk))
        self.assertTrue(
            all(
                response.data[index]["occurred_at"] >= response.data[index + 1]["occurred_at"]
                for index in range(len(response.data) - 1)
            )
        )
