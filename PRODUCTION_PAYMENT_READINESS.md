# Payment setup status

## Current state

- Pro and Max checkout are paused in the application.
- The Worker exposes only `GET /api/billing/config` for plan availability; both plans report `enabled: false`.
- The frontend scan endpoint returns HTTP 503 while paid plans are paused and does not fetch a target.
- The previous payment-provider code and its Worker secrets have been removed from the staging setup.
- Existing D1 billing tables and records are retained. No database rows were deleted.
- Production Cloudflare settings have not been changed or deployed.

## Before accepting payments again

1. Confirm the selected provider can onboard the account and settle funds to its intended bank account.
2. Implement its server-side checkout, webhook verification, entitlement checks, refunds/cancellation handling, and D1 writes.
3. Configure credentials in the staging Worker only and verify checkout with the provider's test environment.
4. Update the terms and privacy policy with the final provider and billing terms.
5. Review the finished staging flow before separately authorizing any Production change.

Do not add credentials to frontend build variables or commit them to Git.