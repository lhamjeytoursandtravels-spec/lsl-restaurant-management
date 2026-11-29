# LSL Restaurant Management — MVP foundation

A first runnable foundation for the LSL multi-restaurant SaaS. It uses a warm hospitality theme and a tenant-scoped API.

## Included in this first build
- Super Admin sign-in and restaurant onboarding (creates each restaurant's first admin)
- Restaurant-scoped menu listing, adding, availability updates and price editing API
- Restaurant admin Wi-Fi settings
- Cashier shift-close records with server-calculated expected cash and an audit entry
- SQLite persistence for local development and a persistent session store

## Not included yet
QR guest ordering, waiter request dashboard, guest registration, loyalty ledger, invoices, WhatsApp sending, payment gateway, full reports, staff management UI, and final restaurant day-close. These are planned next modules. There is no kitchen dashboard.

## Requirements
- Node.js 20+
- npm

## Run locally
1. Copy `.env.example` to `.env`.
2. Change `SESSION_SECRET` and `BOOTSTRAP_SUPERADMIN_PASSWORD` to private values. Use a password of at least 12 characters.
3. Install dependencies: `npm install`
4. Start: `npm start`
5. Open `http://localhost:3000`

The first run creates the Super Admin from the bootstrap environment variables. The bootstrap admin is created only if no Super Admin exists yet.

## Deploying
Use a Node.js host such as Render. Set the environment variables from `.env.example` in the host dashboard. Attach a persistent disk and set `DATABASE_FILE` to a path on that disk. Without persistent storage, local SQLite data may be lost during redeploy/restart. Use HTTPS in production.

## Security and production-readiness notes
- Passwords are hashed with bcrypt.
- Restaurant-scoped endpoints derive restaurant ID from the authenticated session; clients cannot select another tenant's ID.
- Session cookies are HttpOnly and SameSite=Lax; Secure is enabled in production.
- Login is rate-limited and security headers are enabled.
- Menu and closing actions create audit entries.
- This is an MVP foundation, not yet a production-certified POS. Before handling real customer/payment data, add CSRF protection, stronger validation, encrypted Wi-Fi secrets, backups, monitoring, formal tests, database migrations, PostgreSQL deployment, and a reviewed payment/accounting workflow.
- The day-close endpoint currently records a cashier shift close. It does not yet lock the restaurant's business day or reconcile orders/payments; that is a later accounting module.
- Super Admin restaurant creation is currently available only to Super Admin. Restaurant admin and cashier logins are provisioned separately in a future staff-management screen.
