#!/usr/bin/env bash
# Remove everything deploy_demo.sh created (function, role, implicit log
# group) -- and nothing else. Hard rule: this script only ever deletes
# resources named <NAME_PREFIX>-decorator-demo* (default prefix "prisma-airs").
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
PREFIX="${NAME_PREFIX:-prisma-airs}"
FN="${PREFIX}-decorator-demo"
ROLE="${PREFIX}-decorator-demo-role"

case "$PREFIX" in ""|*[!A-Za-z0-9-]*) echo "refusing: NAME_PREFIX must be letters, digits and dashes"; exit 1;; esac

echo "==> deleting Lambda $FN"
if aws lambda get-function --function-name "$FN" --region "$REGION" >/dev/null 2>&1; then
  aws lambda delete-function --function-name "$FN" --region "$REGION"
else
  echo "    (already gone)"
fi

echo "==> deleting log group /aws/lambda/$FN"
if aws logs describe-log-groups --log-group-name-prefix "/aws/lambda/$FN" --region "$REGION" \
     --query 'logGroups[?logGroupName==`/aws/lambda/'"$FN"'`]' --output text | grep -q .; then
  aws logs delete-log-group --log-group-name "/aws/lambda/$FN" --region "$REGION"
else
  echo "    (already gone)"
fi

echo "==> deleting role $ROLE"
if aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  aws iam detach-role-policy --role-name "$ROLE" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole 2>/dev/null || true
  aws iam delete-role-policy --role-name "$ROLE" --policy-name "${PREFIX}-bedrock-invoke" 2>/dev/null || true
  aws iam delete-role --role-name "$ROLE"
else
  echo "    (already gone)"
fi
echo "Done."
