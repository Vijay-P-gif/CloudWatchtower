import { expect, test, type Page } from "@playwright/test";

test.use({ channel: "msedge" });

const requirement = (
  id: string,
  status: string,
  extra: Record<string, unknown> = {},
) => ({
  id,
  status,
  description: `Description for ${id}.`,
  evidence_source: "correlation_evidence.events",
  required_fields: ["source", "name"],
  source_references: [],
  unavailable_reasons: [],
  ...extra,
});

const coverage = {
  contract_version: "correlation-evidence-v1",
  assessment_status: "partial",
  search_basis: "linked_correlation_evidence",
  coverage_counts: {
    observed: 1,
    not_observed: 1,
    unavailable: 1,
    not_applicable: 1,
    assessed_applicable: 2,
    satisfied_applicable: 1,
  },
  requirements: [
    requirement("IG-IDENTITY-CREATION", "observed", {
      source_references: [
        {
          event_row_id: 101,
          event_id: "evt-create-user",
          event_time: "2026-12-30T10:00:00+00:00",
        },
      ],
    }),
    requirement("IG-ADMIN-POLICY-ATTACHMENT", "not_observed"),
    requirement("IG-SAMPLE-UNAVAILABLE", "unavailable", {
      unavailable_reasons: ["relevant_evidence_fields_incomplete"],
    }),
    requirement("IG-NOT-APPLICABLE", "not_applicable", {
      not_applicable_reason: "alternative_basis_applies",
    }),
  ],
  conflicts: [
    {
      type: "conflicting_duplicate_source_records",
      event_row_id: 101,
      differing_fields: ["login"],
    },
  ],
  cross_event_assessment: {
    version: "cross-event-v1",
    status: "unassessed",
    reason: "no_safe_cross_event_contract",
    contract_version: null,
    evaluated_pairs: 0,
  },
  typed_property_evidence: [
    {
      contract_id: "aws.s3.bucket-public-access-block",
      contract_version: 1,
      property_id: "s3.bucket_public_access_block.block_public_acls",
      value_type: "boolean",
      presence_state: "present",
      normalized_value: false,
      subject_id: "bucket-alias",
      evidence_reference: {
        event_row_id: 101,
        event_id: "evt-create-user",
        event_time: "2026-12-30T10:00:00+00:00",
      },
    },
  ],
  state_observation_assessments: [
    {
      request_result: "unconfirmed",
      result_observation: "observed",
      causal_relationship: "not_established",
      observation: { observed_at: "2026-12-30T10:01:00+00:00" },
      comparisons: [
        {
          property_id: "s3.bucket_public_access_block.block_public_acls",
          status: "matches",
          requested_value: false,
          observed_value: false,
        },
      ],
    },
  ],
  conflict_limitation:
    "Only contradictory copies of the same persisted row identity are detected. Cross-event semantic conflict checks remain unavailable.",
  unavailable_reasons: ["relevant_evidence_fields_incomplete"],
  percentage: {
    value: 50,
    numerator: 1,
    denominator: 2,
    method: "observed_applicable_requirements / assessed_applicable_requirements",
  },
};

function detail(coverageValue?: unknown) {
  return {
    id: 7,
    name: "Identity grant",
    rule: "identity-grant",
    status: "Open",
    first: "2026-12-30T10:00:00+00:00",
    last: "2026-12-30T10:00:01+00:00",
    account: "demo-account",
    explanation: "Correlated identity activity.",
    investigate: "Review the linked events.",
    identities: ["operator"],
    resources: ["user/demo"],
    mappings: [],
    evidence: [
      {
        id: 101,
        eventId: "evt-create-user",
        name: "CreateUser",
        time: "2026-12-30T10:00:00+00:00",
        region: "ap-south-1",
        outcome: "Unknown outcome",
      },
    ],
    alerts: [],
    event_count: 1,
    ...(coverageValue === undefined ? {} : { evidence_coverage: coverageValue }),
  };
}

async function openCorrelations(
  page: Page,
  response: () => Promise<{ status: number; body: unknown }>,
) {
  let loggedIn = false;
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace(/^\/api\//, "") + url.search;
    if (path === "settings" && route.request().method() === "GET") {
      return route.fulfill({
        status: loggedIn ? 200 : 401,
        contentType: "application/json",
        body: JSON.stringify(
          loggedIn
            ? {
                role: "viewer",
                owners: [],
                reports: [],
                mode: "demo",
                latest: [],
                collecting: false,
                regions: ["ap-south-1"],
              }
            : { detail: "Sign in required" },
        ),
      });
    }
    if (path === "auth/options")
      return route.fulfill({ json: { oidc: false } });
    if (path === "login" && route.request().method() === "POST") {
      loggedIn = true;
      return route.fulfill({ json: { ok: true } });
    }
    if (path === "siem/correlations?offset=0")
      return route.fulfill({
        json: {
          items: [{ id: 7, name: "Identity grant", severity: "High", status: "Open", last: "2026-12-30T10:00:01+00:00" }],
          more: false,
        },
      });
    if (path === "siem/correlations/7") {
      const result = await response();
      return route.fulfill({ status: result.status, json: result.body });
    }
    return route.fulfill({ json: {} });
  });

  await page.goto("http://127.0.0.1:5173");
  await expect(page.getByLabel("Username")).toBeVisible();
  await page.getByLabel("Username").fill("coverage-test");
  await page.getByLabel("Password").fill("coverage-test");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("link", { name: "Correlations", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Correlated activity" })).toBeVisible();
  await page.getByRole("button", { name: "Identity grant #7" }).click();
}

test("renders all states, backend percentage, references, and existing timeline", async ({ page }) => {
  await openCorrelations(page, async () => ({ status: 200, body: detail(coverage) }));

  await expect(page.getByRole("heading", { name: "Evidence coverage" })).toBeVisible();
  await expect(page.getByText("correlation-evidence-v1")).toBeVisible();
  await expect(page.getByText("partial", { exact: true })).toBeVisible();
  await expect(page.getByText("50% (1/2)")).toBeVisible();
  for (const state of ["observed", "not observed", "unavailable", "not applicable"])
    await expect(page.locator(".coverage-state", { hasText: state }).first()).toBeVisible();
  await expect(page.getByText(/does not establish that the activity never happened/)).toBeVisible();
  await expect(page.getByText("relevant_evidence_fields_incomplete").first()).toBeVisible();
  await expect(page.getByText("alternative_basis_applies")).toBeVisible();
  await expect(page.getByRole("link", { name: "Event evt-create-user", exact: true })).toHaveAttribute("href", "#/investigation/101");
  await expect(page.getByText("Conflicting evidence")).toBeVisible();
  await expect(page.getByText(/Typed request evidence/)).toBeVisible();
  await expect(page.getByText(/Value: false/)).toBeVisible();
  await expect(page.getByText(/not confirmed AWS configuration/)).toBeVisible();
  await expect(page.getByText("Independent resulting-state observations")).toBeVisible();
  await expect(page.getByText(/Request result: unconfirmed/)).toBeVisible();
  await expect(page.getByText(/causality is not established/)).toBeVisible();
  await expect(page.getByText(/Cross-event conflict assessment: unassessed.*no_safe_cross_event_contract/)).toBeVisible();
  await expect(page.getByText(/conflicting_duplicate_source_records.*Fields: login.*Event row 101/)).toBeVisible();
  await expect(page.getByText(/Cross-event semantic conflict checks remain unavailable/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Evidence timeline" })).toBeVisible();
  await expect(page.getByText("1 of 1 related events")).toBeVisible();
});

test("omits a suppressed percentage and supports an older detail response", async ({ page }) => {
  let reads = 0;
  await openCorrelations(page, async () => ({
    status: 200,
    body: reads++ === 0
      ? detail({ ...coverage, percentage: null, requirements: [] })
      : detail(),
  }));
  await expect(page.getByRole("heading", { name: "Evidence coverage" })).toBeVisible();
  await expect(page.getByText("Coverage percentage")).toHaveCount(0);
  await expect(page.getByText("No requirements are available for this assessment.")).toBeVisible();

  await page.getByRole("button", { name: "Identity grant #7" }).click();
  await expect(page.getByText("Evidence coverage is unavailable in this response.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Evidence timeline" })).toBeVisible();
});

test("shows detail loading and API errors", async ({ page }) => {
  let reads = 0;
  await openCorrelations(page, async () => {
    reads++;
    if (reads > 1)
      return { status: 500, body: { detail: "Coverage request failed" } };
    await new Promise((resolve) => setTimeout(resolve, 350));
    return { status: 200, body: detail(coverage) };
  });
  await expect(page.getByRole("status").getByText("Loading correlation details…")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Evidence coverage" })).toBeVisible();

  await page.getByRole("button", { name: "Identity grant #7" }).click();
  await expect(page.getByRole("alert")).toContainText("Coverage request failed");
});
