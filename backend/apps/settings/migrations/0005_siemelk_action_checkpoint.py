from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("settings", "0004_runtimeconfig_dashboard_refresh_interval_seconds"),
    ]

    operations = [
        migrations.CreateModel(
            name="SiemElkActionCheckpoint",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("host", models.URLField(max_length=500)),
                ("index_name", models.CharField(max_length=255)),
                ("last_completed_at", models.DateTimeField(blank=True, null=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "setting_siem_elk_action_checkpoint",
            },
        ),
        migrations.AddConstraint(
            model_name="siemelkactioncheckpoint",
            constraint=models.UniqueConstraint(fields=("host", "index_name"), name="elk_checkpoint_host_index_uniq"),
        ),
    ]
