#!/usr/bin/env bash
set -euo pipefail

status=0
excludes=(
  ':!scripts/hygiene.sh'
  ':!docs/plans/'
  ':!docs/progress/'
)

report_matches() {
  local label="$1"
  local matches="$2"
  if [[ -n "$matches" ]]; then
    echo "HYGIENE FAIL ($label):" >&2
    echo "$matches" >&2
    status=1
  fi
}

# 1. Placeholder repository owners (LP-B1).
matches=$(git grep -nE 'YOUR[-]ORG|example-org|<owner>' -- "${excludes[@]}" || true)
report_matches "placeholder owner" "$matches"

# 2. Personal home paths (LP-M6).
matches=$(git grep -nE '/home/[a-z]|/Users/[A-Za-z]|C:\\+Users' -- "${excludes[@]}" || true)
report_matches "personal home path" "$matches"

# 3. Private key headers outside tests/.
matches=$(git grep -nE 'BEGIN [A-Z ]*PRIVATE KEY' -- "${excludes[@]}" ':!tests/' || true)
report_matches "private key header" "$matches"

# 4. Retired GitHub Actions runners (LP-M4).
matches=$(git grep -nE 'macos-13|ubuntu-20\.04' -- '.github/' || true)
report_matches "retired CI runner" "$matches"

# 5. E-mail addresses other than noreply@, security@, and RFC 2606 test/example domains.
raw_emails=$(git grep -nE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -- "${excludes[@]}" || true)
if [[ -n "$raw_emails" ]]; then
  filtered_emails=""
  while IFS= read -r line; do
    stripped=$(printf '%s\n' "$line" | sed -E \
      -e 's/(noreply|security)@[A-Za-z0-9.-]+\.[A-Za-z]{2,}//g' \
      -e 's/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.)?(test|example|invalid)\b//g' \
      -e 's/[A-Za-z0-9._%+-]+@example\.(com|org|net)\b//g')
    if printf '%s\n' "$stripped" | grep -qE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'; then
      filtered_emails+="${line}"$'\n'
    fi
  done <<< "$raw_emails"
  report_matches "disallowed email address" "${filtered_emails%$'\n'}"
fi

if [[ "$status" -eq 0 ]]; then
  echo "hygiene check passed"
fi
exit "$status"
