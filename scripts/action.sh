#!/usr/bin/env bash
# Steps of the GitHub Action in action.yml. Inputs arrive as CAGEPROOF_INPUT_*
# environment variables and are only ever used as data.
#
#   action.sh prepare   check the inputs and report the Go version to install
#   action.sh check     build CageProof, run it and publish the result
set -euo pipefail

action_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
command=$CAGEPROOF_INPUT_COMMAND

# stop MESSAGE: fail without a result. MESSAGE must not contain input values.
stop() {
  echo "::error title=CageProof::$1"
  {
    echo "## CageProof: error"
    echo
    echo "No check result was recorded. $1"
  } >> "$GITHUB_STEP_SUMMARY"
  exit "${2:-2}"
}

prepare() {
  [ "$RUNNER_OS" = Linux ] || stop "This Action needs a Linux runner with Docker."
  [ "$CAGEPROOF_INPUT_AUTHORIZED" = true ] ||
    stop "Set the authorized input to true only if you own this Docker environment or have permission to test it."

  case $command in
    inspect)
      local has_containers=false has_compose_file=false has_compose_project=false
      if [[ $CAGEPROOF_INPUT_CONTAINERS =~ [^[:space:]] ]]; then has_containers=true; fi
      if [ -n "${CAGEPROOF_INPUT_COMPOSE_FILE:-}" ]; then has_compose_file=true; fi
      if [ -n "${CAGEPROOF_INPUT_COMPOSE_PROJECT:-}" ]; then has_compose_project=true; fi
      local selectors=0
      if [ "$has_containers" = true ]; then selectors=$((selectors + 1)); fi
      if [ "$has_compose_file" = true ]; then selectors=$((selectors + 1)); fi
      if [ "$has_compose_project" = true ]; then selectors=$((selectors + 1)); fi
      [ "$selectors" -le 1 ] ||
        stop "Use only one of containers, compose-file or compose-project for inspect."
      [ "$selectors" -eq 1 ] ||
        stop "Name at least one running container or set compose-file or compose-project."
      [ -z "$CAGEPROOF_INPUT_POLICY" ] || stop "The policy input applies only to the test command."
      ;;
    test)
      [ -n "$CAGEPROOF_INPUT_POLICY" ] || stop "The test command needs the policy input."
      [ -z "$CAGEPROOF_INPUT_CONTAINERS" ] || stop "The containers input applies only to the inspect command."
      [ -z "${CAGEPROOF_INPUT_COMPOSE_FILE:-}" ] || stop "The compose-file input applies only to the inspect command."
      [ -z "${CAGEPROOF_INPUT_COMPOSE_PROJECT:-}" ] || stop "The compose-project input applies only to the inspect command."
      ;;
    *) stop "The command input must be inspect or test." ;;
  esac

  local go_version
  go_version=$(sed -n 's/^go \([0-9.]*\)$/\1/p' "$action_dir/go.mod")
  [ -n "$go_version" ] || stop "The Go version is missing from go.mod." 3
  echo "go-version=$go_version" >> "$GITHUB_OUTPUT"
}

check() {
  local work report summary diff_path
  work=$(mktemp -d "$RUNNER_TEMP/cageproof.XXXXXXXX")
  report=$work/containment-report.json
  summary=$work/containment-summary.md
  diff_path=$work/containment-diff.md

  # The caller's Go settings do not apply to this build.
  env GOFLAGS= GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 \
    go -C "$action_dir" build -trimpath -buildvcs=false -o "$work/cageproof" ./cmd/cageproof ||
    stop "CageProof could not be built. See the job log." 3

  local args=("$command" --authorized "--timeout=$CAGEPROOF_INPUT_TIMEOUT" "--output=$report" "--summary=$summary")
  local signed=false
  if [ -n "${CAGEPROOF_INPUT_SIGNING_KEY:-}" ]; then
    args+=("--signing-key=$CAGEPROOF_INPUT_SIGNING_KEY")
    signed=true
  fi
  if [ "$command" = inspect ]; then
    if [ -n "${CAGEPROOF_INPUT_COMPOSE_FILE:-}" ]; then
      args+=("--name=$CAGEPROOF_INPUT_NAME" "--compose-file=$CAGEPROOF_INPUT_COMPOSE_FILE")
    elif [ -n "${CAGEPROOF_INPUT_COMPOSE_PROJECT:-}" ]; then
      args+=("--name=$CAGEPROOF_INPUT_NAME" "--compose-project=$CAGEPROOF_INPUT_COMPOSE_PROJECT")
    else
      local containers
      read -r -d '' -a containers <<< "$CAGEPROOF_INPUT_CONTAINERS" || true
      args+=("--name=$CAGEPROOF_INPUT_NAME" -- "${containers[@]}")
    fi
  else
    args+=("--policy=$CAGEPROOF_INPUT_POLICY")
  fi

  # Messages can quote inputs and container settings, so the runner must not
  # read workflow commands in them.
  local token code=0
  token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  echo "::stop-commands::$token"
  "$work/cageproof" "${args[@]}" 2>&1 || code=$?
  if [ "$code" -ne 0 ] && [ -s "$summary" ]; then
    echo
    cat "$summary"
  fi
  echo
  echo "::$token::"

  if [ ! -s "$report" ] || [ ! -s "$summary" ]; then
    [ "$code" -ne 0 ] || code=3
    stop "CageProof did not complete and wrote no report. See the job log." "$code"
  fi
  local baseline=${CAGEPROOF_INPUT_BASELINE:-}
  local regression=false diff_failed=false diff_output="" diff_code=0
  if [ -n "$baseline" ]; then
    local diff_token
    diff_token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    echo "::stop-commands::$diff_token"
    "$work/cageproof" diff --baseline "$baseline" --current "$report" --output "$diff_path" 2>&1 || diff_code=$?
    echo
    echo "::$diff_token::"
    case $diff_code in
      0) ;;
      1) regression=true ;;
      *) diff_failed=true ;;
    esac
    if [ -s "$diff_path" ]; then
      diff_output=$diff_path
    fi
  fi
  local result message final_code=$code
  if [ "$diff_failed" = true ]; then
    result=error
    message="The baseline diff could not be completed, so this is not a pass."
    final_code=2
  else
    case $code in
      0)
        if [ "$regression" = true ]; then
          result=fail
          message="The checks passed, but the baseline diff found a regression."
          final_code=1
        else
          result=pass
          message="No check failed."
        fi
        ;;
      1)
        result=fail
        message="At least one check failed. The run summary and the report name the containers and settings."
        ;;
      *)
        result=error
        message="At least one check could not be completed, so this is not a pass."
        ;;
    esac
  fi
  {
    echo "result=$result"
    echo "report=$report"
    echo "summary=$summary"
    echo "diff=$diff_output"
    echo "regression=$regression"
    echo "signed=$signed"
  } >> "$GITHUB_OUTPUT"
  {
    echo "## CageProof: $result"
    echo
    echo "$message"
    if [ -n "$diff_output" ]; then
      echo
      echo "Baseline diff: kept as \`containment-diff.md\` in the report artifact."
    fi
    echo
    # GitHub drops a step summary larger than 1 MiB.
    if [ "$(wc -c < "$summary")" -le 1000000 ]; then
      cat "$summary"
    else
      echo "The summary is too long to show here. It is in the report artifact."
    fi
  } >> "$GITHUB_STEP_SUMMARY"
  [ "$final_code" -eq 0 ] || echo "::error title=CageProof::$message"
  exit "$final_code"
}

case ${1:-} in
  prepare) prepare ;;
  check) check ;;
  *) echo "usage: action.sh prepare|check" >&2; exit 2 ;;
esac
