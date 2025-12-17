#!/bin/bash
set -e


until curl -s http://localhost:4566/_localstack/health | grep -q '"lambda":.*"available"'; do
  echo "Ожидаем готовности Lambda..."
  sleep 2
done

export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1

echo "Создаём DynamoDB таблицы"

aws --endpoint-url=http://localhost:4566 dynamodb create-table \
  --table-name Users \
  --attribute-definitions \
      AttributeName=userId,AttributeType=S \
      AttributeName=email,AttributeType=S \
  --key-schema \
      AttributeName=userId,KeyType=HASH \
  --global-secondary-indexes '[
        {
          "IndexName": "EmailIndex",
          "KeySchema": [
            { "AttributeName": "email", "KeyType": "HASH" }
          ],
          "Projection": { "ProjectionType": "ALL" }
        }
  ]' \
  --billing-mode PAY_PER_REQUEST || true


aws --endpoint-url=http://localhost:4566 dynamodb create-table \
  --table-name RefreshTokens \
  --attribute-definitions \
    AttributeName=tokenId,AttributeType=S \
    AttributeName=refreshToken,AttributeType=S \
  --key-schema AttributeName=tokenId,KeyType=HASH \
  --global-secondary-indexes \
'[
  {
    "IndexName": "RefreshTokenIndex",
    "KeySchema": [
      { "AttributeName": "refreshToken", "KeyType": "HASH" }
    ],
    "Projection": { "ProjectionType": "ALL" }
  }
]' \
  --billing-mode PAY_PER_REQUEST || true

aws --endpoint-url=http://localhost:4566 dynamodb create-table \
  --table-name RevokedTokens \
  --attribute-definitions AttributeName=token,AttributeType=S \
  --key-schema AttributeName=token,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST || true

aws --endpoint-url=http://localhost:4566 dynamodb create-table \
  --table-name AccessTokenUsage \
  --attribute-definitions AttributeName=token,AttributeType=S \
  --key-schema AttributeName=token,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST || true

echo " Создаём S3 bucket для логов"

aws --endpoint-url=http://localhost:4566 s3api create-bucket \
  --bucket auth-app-logs || true

aws --endpoint-url=http://localhost:4566 s3api put-bucket-versioning \
    --bucket auth-app-logs \
    --versioning-configuration Status=Enabled || true



echo " Устанавливаем зависимости Lambda "
cd /app
npm install aws-sdk jsonwebtoken bcryptjs uuid --production

echo "=== Упаковка Lambda ==="
zip -r lambda.zip lambda.js node_modules >/dev/null

aws --endpoint-url=http://localhost:4566 lambda delete-function --function-name auth-lambda 2>/dev/null || true

aws --endpoint-url=http://localhost:4566 lambda create-function \
  --function-name auth-lambda \
  --runtime nodejs18.x \
  --role arn:aws:iam::000000000000:role/lambda-role \
  --handler lambda.handler \
  --zip-file fileb:///app/lambda.zip \
  --environment Variables="{JWT_SECRET=access_secret_123456789,JWT_REFRESH_SECRET=refresh_secret_987654321}" \
  --timeout 30 \
  --memory-size 512

echo "Создаём REST API"

API_ID=$(aws --endpoint-url=http://localhost:4566 apigateway create-rest-api \
  --name AuthAPI \
  --query 'id' \
  --output text)

echo "API ID = $API_ID"

ROOT_ID=$(aws --endpoint-url=http://localhost:4566 apigateway get-resources \
  --rest-api-id "$API_ID" --query 'items[0].id' --output text)

echo "ROOT = $ROOT_ID"

create_resource() {
  local path=$1
  
  aws --endpoint-url=http://localhost:4566 apigateway create-resource \
    --rest-api-id "$API_ID" \
    --parent-id "$ROOT_ID" \
    --path-part "$path" \
    --query "id" --output text
}

REG_ID=$(create_resource register)
LOGIN_ID=$(create_resource login)
REFRESH_ID=$(create_resource refresh)
PROFILE_ID=$(create_resource profile)
LOGOUT_ID=$(create_resource logout)


create_method_and_integration() {
    RES_ID=$1
    METHOD=$2

    aws --endpoint-url=http://localhost:4566 apigateway put-method \
      --rest-api-id "$API_ID" \
      --resource-id "$RES_ID" \
      --http-method "$METHOD" \
      --authorization-type "NONE"

    aws --endpoint-url=http://localhost:4566 apigateway put-integration \
      --rest-api-id "$API_ID" \
      --resource-id "$RES_ID" \
      --http-method "$METHOD" \
      --type AWS_PROXY \
      --integration-http-method POST \
      --uri arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000000:function:auth-lambda/invocations
}

create_method_and_integration "$REG_ID" POST
create_method_and_integration "$LOGIN_ID" POST
create_method_and_integration "$REFRESH_ID" POST
create_method_and_integration "$PROFILE_ID" GET
create_method_and_integration "$LOGOUT_ID" POST


echo "Разрешения Lambda "
aws --endpoint-url=http://localhost:4566 lambda add-permission \
  --function-name auth-lambda \
  --statement-id apigw \
  --action lambda:InvokeFunction \
  --principal apigateway.amazonaws.com \
  --source-arn "arn:aws:execute-api:us-east-1:000000000000:$API_ID/*/*" 2>/dev/null || true

echo "Деплой API"

aws --endpoint-url=http://localhost:4566 apigateway create-deployment \
  --rest-api-id "$API_ID" \
  --stage-name prod


echo "Готово!"
echo "БАЗОВЫЙ URL:"
echo "http://localhost:4566/restapis/$API_ID/prod/_user_request_/"

