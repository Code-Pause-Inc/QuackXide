# Researcher guide: queries that pass disclosure control

A research query returns aggregates over a steward's dataset, never its
rows. Every query that reaches the dataset costs one unit of the grant's
budget, whether it returns a result or is refused, so this guide sets out
the rules before you spend budget learning them: how to name the table,
what a query may contain, what the result holds, how your key opens it
and what losing your device means, what costs a unit, and what each
refusal means.

Every SQL example below runs as a test
(`backend/crates/quackxide-engine/tests/researcher_guide.rs`) and gets the
outcome its opening comment states, so the guide and the system cannot
drift apart. The examples query a sample table, `people`, of 15 rows: a unique
`id`, a department `dept` (`eng` and `ops` with 6 rows each, `legal` with 2
and `ceo` with 1) and a `salary`. They use a minimum cohort size of 5; a
deployment's is at least 11, and every result reports it as `min_cohort`.

## Naming the table

A dataset's table is named by its slug, as its listing's data dictionary
shows it. Write it unquoted when it is a plain lowercase identifier (a
letter or `_`, then letters, digits and `_`) that is not an SQL keyword,
and double-quoted otherwise: `health`, but `"2026-cohorts"` and `"select"`.
The data dictionary gives the name already quoted where it needs to be.

```sql
-- Rows: [{"n":15}]
SELECT COUNT(*) AS n FROM "2026-cohorts"
```

Unquoted, `2026-cohorts` reads as a number minus a name, so the query
does not plan, and that costs a unit like any other refusal:

```sql
-- Error: query_invalid
SELECT COUNT(*) AS n FROM 2026-cohorts
```

Column names are the dictionary's. Quote one that is not a plain lowercase
identifier.

## `COUNT(*) AS n` in every query

`n` is the size of each group, and disclosure control reads it to decide
what to release. Every query includes `COUNT(*) AS n` (or `COUNT(1)`): a
genuine count of the group's rows, with no `DISTINCT`, no `FILTER` and no
column argument, which counts only non-null values. A column `n` that is
computed, cast or renamed from another column is refused.

```sql
-- Rows: [{"n":15}]
SELECT COUNT(*) AS n FROM people
```

```sql
-- Refused: missing_count
SELECT dept, AVG(salary) AS mean FROM people GROUP BY dept
```

```sql
-- Refused: count_not_genuine
SELECT dept, COUNT(*) * 10 AS n FROM people GROUP BY dept
```

## What a query may contain

One aggregation over the dataset's table:

* **Aggregates:** `COUNT`, `SUM` and `AVG` of plain columns (or a literal),
  with no `FILTER` and no `ORDER BY` inside them. `COUNT(DISTINCT column)`
  may sit beside `n`; `SUM` and `AVG` take no `DISTINCT`.
* **`WHERE`:** filters on the table's columns.
* **`GROUP BY`:** columns or expressions, but not `ROLLUP`, `CUBE` or
  `GROUPING SETS`.
* **Above the aggregate:** `HAVING`, `ORDER BY`, `LIMIT` and `OFFSET`, and
  arithmetic on the aggregates.
* **Subqueries and `WITH`:** in `FROM`, a subquery or common table
  expression may filter the table and select or rename its columns, or wrap
  the aggregate. Nothing below the aggregate may compute a column, sort or
  limit the rows, or read another table.

Every expression, wherever it appears, must be one that cannot fail on any
row: comparisons; `AND`, `OR` and `NOT`; `IN` with a list of literals;
`LIKE` and `ILIKE` with a pattern of at most 1,000 characters; `BETWEEN`;
`IS NULL` and the other `IS` tests; `+`, `-` and `*` on integers or on
floats; `/` and `%` on floats, or on integers by a literal other than 0 and
-1; `||`; negation of a float (for an integer, write `0 - x`); `CASE`;
`COALESCE`, `NULLIF`, `lower` and `upper`; `TRY_CAST`; and a cast that
accepts every value: integer to float, a number, boolean or text to text,
or a value to its own type. A text column compared with a number is cast
to a number, which can fail, so compare text with text.
Expressions that fail on some rows would answer a question about rows that
disclosure control withholds, so they are refused before the query runs,
whatever the data.

```sql
-- Rows: [{"dept":"eng","n":6,"mean_salary":102.5},{"dept":"ops","n":6,"mean_salary":202.5}]
SELECT dept, COUNT(*) AS n, AVG(salary) AS mean_salary
FROM people
WHERE salary < 1000
GROUP BY dept
ORDER BY dept
```

```sql
-- Rows: [{"band":1,"n":6},{"band":2,"n":6}]
-- Suppressed: 2
SELECT salary / 100 AS band, COUNT(*) AS n
FROM people
GROUP BY salary / 100
ORDER BY band
```

```sql
-- Rows: [{"dept":"eng","n":6}]
SELECT dept, COUNT(*) AS n
FROM people
GROUP BY dept
HAVING COUNT(*) > 1
ORDER BY n DESC, dept
LIMIT 1
```

```sql
-- Rows: [{"dept":"eng","n":6,"total":615},{"dept":"ops","n":6,"total":1215}]
WITH staff AS (
  SELECT dept, salary AS pay FROM people WHERE dept IN ('eng', 'ops')
)
SELECT dept, COUNT(*) AS n, SUM(pay) AS total
FROM staff
GROUP BY dept
ORDER BY dept
```

```sql
-- Rows: [{"n":15,"depts":4}]
SELECT COUNT(*) AS n, COUNT(DISTINCT dept) AS depts FROM people
```

```sql
-- Rows: [{"dept":"eng","n":6}]
SELECT dept, COUNT(*) AS n FROM people WHERE lower(dept) LIKE 'e%' GROUP BY dept
```

## What a result holds

A result has `rows`, the released groups; `row_count`; `suppressed_rows`;
`min_cohort`, the deployment's minimum cohort size; `budget_remaining`, the
grant's units left after this query; `mode`; `tee_platform`; and
`object_count`, which clients must not depend on. A sealed query's result
is this payload sealed to your enrolled key and signed by the enclave
(ADR 0010); only your key opens it.

**Suppression.** A group whose `n` is below `min_cohort` is withheld, and
`suppressed_rows` counts the withheld groups. Here `legal` (2 rows) and
`ceo` (1 row) are withheld:

```sql
-- Rows: [{"dept":"eng","n":6},{"dept":"ops","n":6}]
-- Suppressed: 2
SELECT dept, COUNT(*) AS n FROM people GROUP BY dept ORDER BY dept
```

A non-zero `suppressed_rows` tells you that some group below `min_cohort`
matched the query. Suppression runs after `HAVING`, `ORDER BY` and `LIMIT`,
so they cannot bring a withheld group forward.

**Dominated sums and means.** A `SUM` or `AVG` that one or two rows
dominate is released as null, which the JSON leaves out of the row: one
person's value would otherwise show through the total. The row keeps `n`
and its other cells, and `suppressed_rows` does not count masked cells.
Here the one `ceo` salary is 94% of the total:

```sql
-- Rows: [{"n":7}]
SELECT COUNT(*) AS n, SUM(salary) AS total FROM people WHERE dept IN ('ceo', 'eng')
```

`HAVING`, `ORDER BY` and expressions over a masked sum read the null.

## Your key and sealed results

The research portal sends each query sealed to the verified enclave, and
the result comes back sealed to your key and signed by the enclave (ADR
0010). Your browser's crypto worker checks the result against the query it
sent (the enclave it verified, your tenant, the grant, the SQL and a
fresh nonce drawn for that query) and opens it; the portal shows a result
only after that. A result that fails a check is discarded unopened, and
the portal names the check: another enclave key set, a classical-only
(`HPK1`) result, a signature that does not match, or a result sealed to
another key. Such a result arrived after the query was sent, so the
query was most likely charged; the allowance the portal reloads says.

Before the first query, the portal sets up your key in this browser: it
creates a hybrid (`HPK2`) key pair, keeps the private key encrypted under
a non-extractable browser key, and enrolls the public key with the
service, which keeps the first key an account enrolls and refuses any
other. The portal shows the key's fingerprint and asks you to acknowledge
what follows. A browser that cannot run the encryption module is refused,
and sends no query.

### If you lose this device

Only the key in this browser opens your results. Losing the device,
clearing this browser's site data, or moving to another browser or profile
loses that key, and no one can recover it, the operator included.

* **Results already shown** are not stored anywhere: the portal keeps a
  result only while its page is open, so copy what you need before you
  leave it.
* **Results in flight** (a query sent whose result has not opened yet)
  are lost. The result is sealed to the lost key, so no one can open it,
  and the query was charged. The same holds on the same device if you
  close or reload the page before the result opens: the browser keeps the
  nonce it drew for the query only in memory, and a result opens only
  against the query it answers. Run the query again, which is charged
  again.
* **Future results** cannot reach you. Enrollment is create-once, so a new
  device or a cleared browser is refused ("Your account's keys are on
  another device"), and this version has no way to replace a lost key.
  Your grants and their budgets belong to your account and are not
  affected, but no query can return a result until key replacement is
  supported.

## The budget

Each research query costs one unit of the grant's budget, charged after
the grant check, the enclave attestation gate and the check of the
dataset's current snapshot record, and before the query waits for a
plaintext slot, the dataset's key is released, the data is decrypted and
the SQL is planned. Every outcome after the charge costs the unit,
refusals and failures included, and nothing is refunded. Only the steward
can raise the budget.

Free, because they come before the charge:

* a malformed request (400 `malformed_request`), a body over the size limit
  (413) or not sent as JSON (415), and a missing or invalid token (401);
* a sealed query whose recipient key is not your enrolled key, or with no
  key enrolled (403 `forbidden`);
* no active grant for the dataset (403 `grant_refused`), which is also the
  answer once the steward has deleted the dataset, or a grant registry that
  cannot be read (502 `backend`);
* failed attestation and missing configuration (503
  `attestation_unavailable`, `query_unavailable`, `research_unavailable`);
* a snapshot record the steward's key can never open, or a storage failure
  reading it (502 `backend`, 503 `storage_unavailable`);
* a sealed query's replay checks (409), and the same sealed query sent again,
  which gets its stored response;
* an exhausted budget (429 `budget_exhausted`).

Charged: SQL that does not plan (400 `query_invalid`) or fails while it
runs (400 `query_failed`), every disclosure-control refusal (422
`query_rejected`), every size limit (422 `query_limit`), no plaintext slot
within the wait (503 `query_busy`), a dataset that does not match its
declaration (502 `dataset_mismatch`), a key-release or storage failure
after the charge (502 `backend`, 503 `storage_unavailable`), and a query
that was running when the steward deleted the dataset, which fails closed
(502 `backend`) rather than answer from data being deleted. A charge the
budget ledger cannot make (502 `backend`) may have spent the unit. Since a
500, 502 or 503 can come before or after the charge, read the grant's
budget after a refusal instead of inferring a charge from the status.

## Refusals

A refusal is a JSON body: `error`, a fixed message that never quotes the
query or the data; `code`, a stable machine-readable code; and, for a
refused query or a size limit, `reason`. Tell refusals apart by `code` and
`reason`, never by the message or the status alone.

```json
{"error": "joins are not permitted", "code": "query_rejected", "reason": "join"}
```

### Refused queries (422 `query_rejected`)

A refused query's `reason` names the first construct disclosure control
refused, reading the query's plan from the top. The plan follows from the
SQL and the table's schema alone, so the reason describes the query, never
the data. Each costs a unit.

`no_aggregate`: the result is the table's rows.

```sql
-- Refused: no_aggregate
SELECT id, salary FROM people
```

`no_table`: no `FROM`, a `VALUES` list, or a table function such as
`generate_series` or `range`, whose rows the query makes itself rather than
reads from the dataset.

```sql
-- Refused: no_table
SELECT 9999 AS n
```

```sql
-- Refused: no_table
SELECT COUNT(*) AS n FROM generate_series(1, 10)
```

`join`: any join, a comma between two tables included.

```sql
-- Refused: join
SELECT a.dept, COUNT(*) AS n FROM people a JOIN people b ON a.dept = b.dept GROUP BY a.dept
```

`set_operation`: `UNION`, `INTERSECT` or `EXCEPT`, with or without `ALL`.
`INTERSECT` and `EXCEPT` run as semi and anti joins, so a `SEMI` or `ANTI`
join gets this reason too.

```sql
-- Refused: set_operation
SELECT dept, COUNT(*) AS n FROM people GROUP BY dept
UNION ALL
SELECT dept, COUNT(*) AS n FROM people GROUP BY dept
```

`window`: a window function (`OVER`).

```sql
-- Refused: window
SELECT dept, COUNT(*) OVER () AS n FROM people
```

`distinct`: `SELECT DISTINCT`; group with `GROUP BY` and `COUNT(*) AS n`
instead.

```sql
-- Refused: distinct
SELECT DISTINCT dept FROM people
```

`subquery`: a scalar subquery, `IN (SELECT …)` or `EXISTS`. A subquery in
`FROM` is not one of these.

```sql
-- Refused: subquery
SELECT COUNT(*) AS n FROM people WHERE salary > (SELECT AVG(salary) FROM people)
```

`grouping_sets`: `ROLLUP`, `CUBE` or `GROUPING SETS`, whose subtotals beside
their groups would give away a withheld group.

```sql
-- Refused: grouping_sets
SELECT dept, COUNT(*) AS n FROM people GROUP BY ROLLUP(dept)
```

`nested_aggregate`: an aggregate over another aggregate's result.

```sql
-- Refused: nested_aggregate
SELECT c, COUNT(*) AS n FROM (SELECT dept, COUNT(*) AS c FROM people GROUP BY dept) t GROUP BY c
```

`row_generating`: an operator that makes rows of its own, `UNNEST` or a
recursive `WITH`.

```sql
-- Refused: row_generating
SELECT dept, COUNT(*) AS n
FROM (SELECT dept, UNNEST(make_array(1, 2)) AS copy FROM people) t
GROUP BY dept
```

`limit_below_aggregate`: `LIMIT`, `OFFSET` or `ORDER BY` in a subquery
below the aggregate, which picks rows by position.

```sql
-- Refused: limit_below_aggregate
SELECT COUNT(*) AS n, SUM(salary) AS total
FROM (SELECT * FROM people ORDER BY salary DESC LIMIT 5) t
```

`computed_below_aggregate`: a subquery below the aggregate that computes a
column rather than selecting or renaming one. Compute in `WHERE`,
`GROUP BY` or above the aggregate instead.

```sql
-- Refused: computed_below_aggregate
SELECT COUNT(*) AS n, SUM(pay) AS total FROM (SELECT salary * 2 AS pay FROM people) t
```

`computed_argument`: an aggregate whose argument is an expression, which
could pick out part of a group.

```sql
-- Refused: computed_argument
SELECT dept, COUNT(*) AS n, SUM(salary * 2) AS doubled FROM people GROUP BY dept
```

`aggregate_not_permitted`: any aggregate but `COUNT`, `SUM` and `AVG`.
`MIN` and `MAX` return one row's value however large the group, and
`ARRAY_AGG`, `STRING_AGG` and `FIRST_VALUE` return values themselves.

```sql
-- Refused: aggregate_not_permitted
SELECT dept, COUNT(*) AS n, MAX(salary) AS top FROM people GROUP BY dept
```

`aggregate_filter`: `FILTER (WHERE …)` on an aggregate, which counts part
of its group. Filter the whole query in `WHERE` instead.

```sql
-- Refused: aggregate_filter
SELECT dept, COUNT(*) AS n, SUM(salary) FILTER (WHERE salary > 150) AS high FROM people GROUP BY dept
```

`aggregate_order_by`: `ORDER BY` among an aggregate's arguments.

```sql
-- Refused: aggregate_order_by
SELECT dept, COUNT(*) AS n, SUM(salary ORDER BY id) AS total FROM people GROUP BY dept
```

`aggregate_distinct`: `SUM` or `AVG` with `DISTINCT`. The dominance check
weighs every row, not every distinct value.

```sql
-- Refused: aggregate_distinct
SELECT dept, COUNT(*) AS n, SUM(DISTINCT salary) AS total FROM people GROUP BY dept
```

`sum_of_interval`: `SUM` or `AVG` of an interval, which has no single
magnitude for the dominance check to weigh.

```sql
-- Refused: sum_of_interval
SELECT COUNT(*) AS n, SUM(INTERVAL '1 day') AS days FROM people
```

`expression_may_fail`: an expression that can fail on some rows, such as a
division by a column, a cast from text to a number, or a function not in
the list above.

```sql
-- Refused: expression_may_fail
SELECT dept, COUNT(*) AS n FROM people WHERE salary / (salary - 100) > 1 GROUP BY dept
```

`operator_not_permitted`: anything else that is not a query over the
table, such as `EXPLAIN` or `DESCRIBE`.

```sql
-- Refused: operator_not_permitted
EXPLAIN SELECT dept, COUNT(*) AS n FROM people GROUP BY dept
```

`statement_not_allowed`: a statement other than a read-only query:
`CREATE`, `DROP`, `INSERT`, `COPY`, `SET` or `PREPARE`. It is refused
before anything runs.

```sql
-- Refused: statement_not_allowed
CREATE TABLE people_copy AS SELECT * FROM people
```

`missing_count` and `count_not_genuine` are above, under
[`COUNT(*) AS n` in every query](#count-as-n-in-every-query).

`disclosure_control`: disclosure control refused a query whose SQL passed
every check above. Either the deployment's disclosure settings refuse
every query, or the query ran out of memory or time over rows that
suppression may withhold. The response does not say which, because whether
a query runs out can depend on the withheld rows. Try a narrower query:
fewer groups, or a tighter `WHERE`.

### Every status and code

| Status | `code` | Meaning | Costs a unit |
| --- | --- | --- | --- |
| 400 | `malformed_request` | The request does not parse: a body that is not JSON or not the expected fields, an invalid steward tenant id, connector slug, object id or path parameter, or a sealed query that does not open | No |
| 400 | `query_invalid` | The SQL could not be planned: a syntax error, an unknown table, column or function, or a type mismatch | Yes |
| 400 | `query_failed` | The query failed while it ran | Yes |
| 401 | `unauthorized` | No valid access token | No |
| 403 | `grant_refused` | No active grant for the dataset; the same whether the grant never existed or was revoked, whether the steward and dataset exist, and whether the steward deleted the dataset | No |
| 403 | `forbidden` | The caller may not do this (an administrator route, or a key rotation), or a sealed query's recipient key is not the researcher's enrolled key, or no key is enrolled | No |
| 404 | `not_found` | No such object, grant, listing or request that the caller may see | No |
| 408 | `request_timeout` | An upload body stopped arriving | No |
| 409 | `conflict` | The request conflicts with what is stored; the message says what to do | No |
| 409 | `reattest` | A sealed query names a key set the enclave no longer holds: verify the enclave again and re-seal | No |
| 409 | `nonce_used` | A sealed query's nonce came with another envelope before: re-seal under a new nonce | No |
| 409 | `query_running` | The same sealed query is still running: send it again later | No |
| 409 | `response_expired` | The same sealed query's stored response has expired: re-seal under a new nonce | No |
| 409 | `stale_snapshot` | An upload's snapshot version is not newer than the dataset's current one | No |
| 409 | `dataset_deleted` | An upload names a dataset its steward deleted; a deleted dataset's name is not used again | No |
| 413 | `payload_too_large` | The body is over the route's size limit | No |
| 415 | `unsupported_media_type` | The body was not sent as JSON (`Content-Type: application/json`) | No |
| 422 | `query_rejected` | Disclosure control refused the query; `reason` says why ([Refused queries](#refused-queries-422-query_rejected)) | Yes |
| 422 | `query_limit` | The query exceeded a size limit, named by `reason`: `input_bytes`, `input_objects`, `decoded_rows`, `decoded_bytes`, `result_rows` or `result_bytes`, and `memory` for an own-data query without zero-knowledge mode | Yes |
| 422 | `list_too_large` | A listing would hold more than 1,000 entries | No |
| 422 | `malformed_upload` | An upload body is malformed | No |
| 422 | `schema_mismatch` | An upload declares another schema than the dataset's recorded one | No |
| 429 | `budget_exhausted` | The grant's budget is spent: ask the steward for a top-up | No |
| 429 | `own_data_budget_exhausted` | An own-data query in zero-knowledge mode: the tenant's budget for the dataset is spent, and only the operator can top it up | No |
| 500 | `internal` | The server's own state is wrong | Before or after the charge |
| 502 | `backend` | A backend failed in a way retrying does not fix | Before or after the charge |
| 502 | `dataset_mismatch` | The stored dataset does not match the schema or row cap its steward declared | Yes |
| 503 | `attestation_unavailable` | The enclave's attestation failed | No |
| 503 | `query_unavailable` | Confidential queries are not configured | No |
| 503 | `research_unavailable` | Research access is not configured | No |
| 503 | `storage_unavailable` | Storage is unavailable for now; retry after `Retry-After` | Before or after the charge |
| 503 | `query_busy` | No plaintext slot came free within the wait; retry after `Retry-After` | Yes |
| 503 | `query_timed_out` | An own-data query without zero-knowledge mode ran past its time limit | No |
| 503 | `auth_not_configured` | Sign-in is not configured | No |
| 503 | `provisioning_unavailable` | Tenant provisioning is not configured | No |
| 503 | `connector_toggles_disabled` | The connector toggles are not enabled | No |
| 503 | `webhook_not_configured` | No billing webhook secret is configured | No |

A research query's memory and time limits are refused as `query_rejected`
with reason `disclosure_control`, not as `query_limit` or
`query_timed_out`. A 503 with an empty body is the API's own time limit for
the request; a sealed research query keeps running after it, and the same
sealed query sent again gets its response.
