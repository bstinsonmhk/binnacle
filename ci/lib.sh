# Sourced by the other scripts in ci/. Not executable on its own.
# shellcheck shell=bash

# Exit code for "the environment stopped us from judging". Never a pass.
export INCONCLUSIVE=75

# Prints a message and, on GitHub, also shows it at the top of the run.
# annotate error|warning|notice TITLE MESSAGE
annotate() {
    if [ "${GITHUB_ACTIONS:-}" = true ]; then
        # A colon or comma would end the title.
        local title=${2//:/%3A}
        echo "::$1 title=${title//,/%2C}::$3"
    else
        echo "$1: $2: $3" >&2
    fi
}

# Prints true or false: whether recursion has been merged. One file, read by
# every workflow, so that there is a single switch to flip.
resolver_ready() {
    local value
    value=$(tr -d '[:space:]' <"$(dirname "${BASH_SOURCE[0]}")/resolver-ready")
    case "$value" in
        true | false) echo "$value" ;;
        *)
            annotate error "Bad switch" "ci/resolver-ready must contain true or false, not '$value'"
            return 1
            ;;
    esac
}
