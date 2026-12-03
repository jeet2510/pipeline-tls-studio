# TLS Setup for Logstash: NFSU Lab (MTAI26-PC-104L)
Authors: Jeet Pandya & Haard Mehta. Reference: https://www.elastic.co/docs/reference/logstash/secure-connection

    docker compose up --build

Open http://localhost:8080. Health: /api/health. API: /api/meta, /api/chain, /api/telemetry?n=50000, /api/certificate-chain.md.
Dev: `cd frontend && npm i && npm run dev` plus `uvicorn main:app --port 8080` in backend/.
Upload CSV columns: handshake_ms,status,bytes_plain,bytes_tls (status = accepted|rejected).
