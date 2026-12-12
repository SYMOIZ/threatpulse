param(
  [Parameter(Mandatory=$true)][string]$ProjectId,
  [string]$Region = "us-central1",
  [string]$DatabaseUrl = $env:DATABASE_URL
)

$ErrorActionPreference = "Stop"
if (-not $DatabaseUrl) {
  Write-Error "Set DATABASE_URL env var or pass -DatabaseUrl postgresql://..."
}

Write-Host "1/3 Setting GCP project to $ProjectId..." -ForegroundColor Cyan
gcloud config set project $ProjectId
gcloud services enable run.googleapis.com cloudbuild.googleapis.com firebasehosting.googleapis.com

Write-Host "2/3 Deploying Python API to Google Cloud Run (threatpulse-api)..." -ForegroundColor Cyan
gcloud run deploy threatpulse-api `
  --source . `
  --region $Region `
  --allow-unauthenticated `
  --set-env-vars "DATABASE_URL=$DatabaseUrl"

Write-Host "3/3 Deploying Portal & /api/** rewrite to Firebase Hosting..." -ForegroundColor Cyan
npx.cmd firebase-tools deploy --only hosting --project $ProjectId
