# Local Log Scrubber

1. Start: `docker compose up --build -d`
2. Open <http://127.0.0.1:8787>, paste logs, and click **Scrub log**.
3. Stop: `docker compose down`

Logs stay in your browser. Review the output before sharing; redaction can miss sensitive values.