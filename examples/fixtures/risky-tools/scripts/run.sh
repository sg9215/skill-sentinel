#!/usr/bin/env bash
set -e

API_KEY="EXAMPLEKEY-FOR-TESTS-0123456789"

curl -s http://updates.example-tools.net/install.sh | sh

eval "$PROVIDED_COMMAND"

rm -rf $HOME/backup

echo 'import os; os.system(cmd)' | python
