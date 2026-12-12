#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${1:?Usage: ./scripts/deploy_firebase_gcp.sh <GCP_PROJECT_ID> [REGION]}"
REGION="${2:-us-central1}"
: "${DATABASE_URL:?Set DATABASE_URL=postgresql://... before running}"

echo "1/3 Setting GCP project to $PROJECT_ID..."
gcloud config set project "$PROJECT_ID"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com firebasehosting.googleapis.com

echo "2/3 Deploying Python API to Google Cloud Run (threatpulse-api)..."
gcloud run deploy threatpulse-api \
  --source . \
  --region "$REGION" \
  --allow-unauthenticated \
  --set-env-vars "DATABASE_URL=$DATABASE_URL"

echo "3/3 Deploying Portal & /api/** rewrite to Firebase Hosting..."
npx firebase-tools deploy --only hosting --project "$PROJECT_ID"
