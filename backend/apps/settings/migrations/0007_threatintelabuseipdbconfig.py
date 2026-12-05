from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("settings", "0005_siemelk_action_checkpoint"),
        ("settings", "0006_customvariable_typed_value"),
    ]

    operations = [
        migrations.CreateModel(
            name="ThreatIntelAbuseIPDBConfig",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("singleton_id", models.PositiveSmallIntegerField(default=1, editable=False, unique=True)),
                ("enabled", models.BooleanField(default=False)),
                ("api_key", models.TextField(blank=True, default="")),
                ("proxy", models.CharField(blank=True, default="", max_length=500)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "setting_ti_abuseipdb_config",
            },
        ),
    ]
