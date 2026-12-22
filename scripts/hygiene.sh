#!/usr/bin/env bash
set -euo pipefail

status=0
excludes=(
  ':!scripts/hygiene.sh'
  ':!docs/plans/'
)

run_git_grep() {
  local rc=0
  git grep -nE "$@" || rc=$?
  if [[ "$rc" -gt 1 ]]; then
    echo "HYGIENE ERROR: git grep failed with exit code $rc" >&2
    exit "$rc"
  fi
}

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
# m9-release-preflight.md uses repos/<owner>/<repo> as a GitHub API URL template.
matches=$(run_git_grep 'YOUR[-]ORG|example-org|<owner>' -- "${excludes[@]}" ':!docs/research/m9-release-preflight.md')
report_matches "placeholder owner" "$matches"

# 2. Personal home paths (LP-M6).
matches=$(run_git_grep '/home/[a-z]|/Users/[A-Za-z]|C:\\+Users' -- "${excludes[@]}")
report_matches "personal home path" "$matches"

# 3. Private key headers outside tests/.
matches=$(run_git_grep 'BEGIN [A-Z ]*PRIVATE KEY' -- "${excludes[@]}" ':!tests/')
report_matches "private key header" "$matches"

# 4. Retired GitHub Actions runners (LP-M4).
matches=$(run_git_grep 'macos-13|macos-14|ubuntu-20\.04' -- '.github/')
report_matches "retired CI runner" "$matches"

# 5. E-mail addresses other than noreply@, security@, and RFC 2606 test/example domains.
# m8.md quotes the disallowed email patterns discussed in review finding m2.
raw_emails=$(run_git_grep '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -- "${excludes[@]}" ':!docs/progress/reviews/m8.md')
if [[ -n "$raw_emails" ]]; then
  filtered_emails=""
  while IFS= read -r line; do
    stripped=$(printf '%s\n' "$line" | sed -E \
      -e 's/(^|[^A-Za-z0-9._%+-])(noreply|security)@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/\1/g' \
      -e 's/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.)?(test|example|invalid)($|[^A-Za-z0-9.-]|\.($|[^A-Za-z0-9]))/\3/g' \
      -e 's/[A-Za-z0-9._%+-]+@example\.(com|org|net)($|[^A-Za-z0-9.-]|\.($|[^A-Za-z0-9]))/\2/g')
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
