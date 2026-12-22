#!/bin/bash
#
# Print the package version: the latest git tag without its "v", or 0.1.0 if there is
# no tag. -g DIR: repository to read. -c: append "-<short commit>". -m: append
# "+<branch>.<local time as YYYYmmddHHMMSS>".

GIT_DIR="."
COMMIT_HASH=false
METADATA=false

while getopts "g:cm" opt; do
    case $opt in
        g) GIT_DIR="$OPTARG" ;;
        c) COMMIT_HASH=true ;;
        m) METADATA=true ;;
        *) exit 1 ;;
    esac
done

cd "$GIT_DIR" || exit 1

VERSION=$(git describe --tags --abbrev=0 2>/dev/null || echo "0.1.0")

VERSION=${VERSION#v}

if [ "$COMMIT_HASH" = true ]; then
    COMMIT=$(git rev-parse --short HEAD)
    VERSION="$VERSION-$COMMIT"
fi

if [ "$METADATA" = true ]; then
    BRANCH=$(git rev-parse --abbrev-ref HEAD)
    TIMESTAMP=$(date +%Y%m%d%H%M%S)
    VERSION="$VERSION+$BRANCH.$TIMESTAMP"
fi

echo "$VERSION"
