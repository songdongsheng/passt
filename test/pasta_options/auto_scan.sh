#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Regression coverage for bidirectional TCP/UDP automatic forwarding.

TEST_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$TEST_DIR/../exeter/sh/exeter.sh"

check_scan() {
    python3 "$TEST_DIR/auto_scan.py" --binary "$TEST_DIR/../../pasta" \
        --family "$1" --mode "$2"
}

for family in 4 6; do
    for mode in 0 1 2 3; do
        name="ipv${family}_mode${mode}"
        exeter_register "$name" check_scan "$family" "$mode"
        exeter_set_description "$name" "IPv${family} bidirectional auto forwarding, mode ${mode}"
    done
done

exeter_main "$@"
