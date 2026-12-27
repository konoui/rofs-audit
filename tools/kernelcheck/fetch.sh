#!/bin/sh
# Downloads what kernelcheck reads of a Linux version.
#
#   tools/kernelcheck/fetch.sh <version, such as v6.18> <new directory>
set -eu
git -c advice.detachedHead=false clone -q --depth 1 --filter=blob:none --sparse -b "$1" https://github.com/torvalds/linux "$2"
git -C "$2" sparse-checkout set fs include ipc kernel mm security block init io_uring lib net rust virt
