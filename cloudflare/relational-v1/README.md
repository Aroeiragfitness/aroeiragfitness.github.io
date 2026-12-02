# Aroeira G Fitness public enrollment + upgrade intake

Production code for the relational Worker and the public GitHub Pages route `/matricula/`.

- Apply `0003_public_enrollment.sql` after the base relational schema. It is additive and does not alter legacy students, memberships, payments, or historical plan snapshots.
- Public catalog: `GET /api/public/enrollment/config`. Public submission: `POST /api/public/enrollment/requests`; uses server-calculated centavo prices, idempotency keys, a per-IP throttle, consent versioning, and AES-GCM encrypted personal details.
- The administrative endpoints `/api/enrollments*`, `/api/enrollment-config`, `/api/enrollment-analytics`, and `/api/enrollment-assignees` require an authenticated session. Only active administrators access applicant details; only the owner changes the catalog.
- Prices, plan allocations, plan labels, activity selection, and schedule preferences are snapshotted at submission. Changes later apply to future submissions only.
- Existing-student requests are not identified from the public site. A staff member must match the submitted name and phone to an active student and current active membership before approval. Effectuation requires approval, preserves old membership history, and intentionally creates no charge.
- Functional Adulto/Aeróbica are separate demand flags but share the commercial group by default. If grouping is switched off, joint selections are rejected until a priced combination is explicitly configured.
