// SPDX-License-Identifier: MIT OR Apache-2.0
// One report through the C ABI, from the raw values to a receipt. It sends nothing: where a real
// app would execute the request, it prints it and answers for the server.
//
//   cc -Iinclude examples/c/report.c -licereport -o report && ./report
//
// The times, nonce, receipt id and keys are fixed so the output is the same on every run. A real
// app takes them from its clock, its random source and its secret store.
#include "icereport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "%s: %s\n", what, icereport_last_error());
    exit(1);
  }
}

// Copies the last string member `name` of `json` into `out`. A real app uses its JSON library.
static void member(const char *json, const char *name, char *out, size_t size) {
  const char *at = NULL, *next = json;
  size_t n = strlen(name);
  while ((next = strstr(next, name)) != NULL) {
    at = next + n;
    next = at;
  }
  check(at != NULL && strncmp(at, "\":\"", 3) == 0, name);
  at += 3;
  n = strcspn(at, "\"");
  check(n < size, name);
  memcpy(out, at, n);
  out[n] = '\0';
}

#define REQUEST                                                                                    \
  "{\"schema\":\"icereport.request/1\",\"category\":\"crash\",\"fields\":["                        \
  "{\"id\":\"user.description\",\"purpose\":\"what the user saw\"}]}"
#define PACKS "\"rule_packs\":[\"strategy-a@0.1.0\"],\"region\":\"DE\""

// Copies the first member `name` of `json`, a flat object, into `out`.
static void object(const char *json, const char *name, char *out, size_t size) {
  const char *at = strstr(json, name);
  check(at != NULL && strncmp(at + strlen(name), "\":{", 3) == 0, name);
  at += strlen(name) + 2;
  size_t n = strcspn(at, "}") + 1;
  check(n < size, name);
  memcpy(out, at, n);
  out[n] = '\0';
}

int main(void) {
  static const uint8_t report_key[32] = {1}, signing_key[32] = {2};
  char digest[80], notice_digest[80], destination[256], claims[1280];

  check(icereport_abi_version() == ICEREPORT_ABI_VERSION, "another ABI than the header's");

  // 1. Collect and scrub.
  icereport_draft *draft = icereport_prepare(
      "{\"request\":" REQUEST ",\"values\":{"
      "\"user.description\":\"Mail to dana.lee@example.com failed\"}}",
      report_key, sizeof report_key);
  check(draft != NULL, "prepare");

  // 2. Show the preview and the notice.
  icereport_connector *github = icereport_connector_new(
      "github", "{\"owner\":\"example-org\",\"repo\":\"example-app\",\"mode\":\"token\"}");
  check(github != NULL, "connector");
  char *preview = icereport_draft_json(draft);
  check(preview != NULL, "preview");
  printf("preview: %s\n", preview);
  icereport_string_free(preview);
  char *notice = icereport_notice(
      github, "{\"request\":" REQUEST "," PACKS ",\"app\":\"Example\",\"destination\":\"GitHub\","
              "\"controller\":\"Example Org\",\"contact\":\"privacy@example.com\","
              "\"basis\":\"consent\"}");
  check(notice != NULL, "notice");
  printf("notice: %s\n", notice);
  // The output's members are sorted, so the digest comes first; the notice has no such member.
  member(notice, "digest", notice_digest, sizeof notice_digest);
  // Where the notice said the report goes: the user agrees to that, so the token names it.
  object(notice, "destination_id", destination, sizeof destination);
  icereport_string_free(notice);

  // 3. The user said yes: record it.
  icereport_keys *keys = icereport_keys_new();
  check(keys != NULL && icereport_keys_add(keys, "host-1", signing_key, sizeof signing_key), "keys");
  icereport_ledger *ledger = icereport_ledger_new(NULL);
  check(ledger != NULL, "ledger");
  char *draft_digest = icereport_draft_digest(draft);
  check(draft_digest != NULL && strlen(draft_digest) < sizeof digest, "digest");
  strcpy(digest, draft_digest);
  icereport_string_free(draft_digest);
  int n = snprintf(
      claims, sizeof claims,
      "{\"schema\":\"icereport.token/1\",\"kid\":\"host-1\","
      "\"nonce\":\"00112233445566778899aabbccddeeff\","
      "\"issued_at\":\"2026-12-27T10:00:00.000Z\",\"expires_at\":\"2026-12-27T10:10:00.000Z\","
      "\"scope\":\"report\",\"draft\":\"%s\",\"category\":\"crash\",\"classes\":[\"S2\"],"
      "\"destination\":%s,\"basis\":\"consent\","
      "\"capture\":{\"method\":\"user_action\",\"preview\":true},"
      "\"notice\":\"%s\",\"profile\":{\"packs\":[\"strategy-a@0.1.0\"],\"region\":\"DE\"},"
      "\"separate\":[\"cross_border\",\"public_destination\"],"
      "\"subject\":{\"child\":false,\"parental_consent\":false}}",
      digest, destination, notice_digest);
  check(n > 0 && (size_t)n < sizeof claims, "claims");
  char *token = icereport_grant(ledger, keys, claims);
  check(token != NULL, "grant");

  // 4. The gate. Store the ledger afterwards, whatever the answer was, and before step 5.
  char context[512];
  n = snprintf(context, sizeof context,
               "{" PACKS ",\"signals\":[],\"now\":\"2026-12-27T10:01:00.000Z\","
               "\"receipt_id\":\"01j9zq4v7e3k8m2n5p6r7s8t9v\",\"notice\":\"%s\"}",
               notice_digest);
  check(n > 0 && (size_t)n < sizeof context, "context");
  icereport_plan *plan = icereport_submit(draft, token, ledger, keys, context, github);
  check(plan != NULL, "submit");
  icereport_plan *again = icereport_submit(draft, token, ledger, keys, context, github);
  printf("the same token again: %s\n", again == NULL ? icereport_last_error() : "accepted?!");
  check(again == NULL, "a used token must be refused");
  char *stored = icereport_ledger_json(ledger);
  check(stored != NULL, "ledger");
  printf("ledger: %s\n", stored);
  icereport_string_free(stored);

  // 5. Execute requests until there is a receipt.
  char *step = icereport_plan_step(plan);
  check(step != NULL, "step");
  while (strncmp(step, "{\"request\":", 11) == 0) {
    printf("%s\n", step);
    icereport_string_free(step);
    step = icereport_plan_respond(
        plan, 201,
        "{\"number\":42,\"html_url\":\"https://github.com/example-org/example-app/issues/42\"}");
    check(step != NULL, "response");
  }
  printf("%s\n", step);
  icereport_string_free(step);

  icereport_string_free(token);
  icereport_plan_free(plan);
  icereport_ledger_free(ledger);
  icereport_keys_free(keys);
  icereport_connector_free(github);
  icereport_draft_free(draft);
  return 0;
}
