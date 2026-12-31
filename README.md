
# JOROB TENT AND CHAIRS SERVICES
## Business Rental Management System

A business management application for tracking tent and chair rentals, clients, staff, attendance, cash payments, equipment returns, expenses and financial performance.

### Technology
- Node.js
- Express.js
- EJS
- PostgreSQL
- Neon Database
- Render Hosting

### Main functions

#### Administrator
- Create and manage staff accounts.
- Change staff passwords and account details.
- Add equipment and set daily rental prices.
- Set and monitor physical equipment quantities.
- View client information and hiring records.
- Monitor equipment booked, hired and returned.
- View cash payments and outstanding balances.
- Record business expenses.
- Monitor estimated profit and loss.
- View staff attendance.

#### Staff
- Sign in using an Admin-created account.
- Record daily attendance.
- Register client details.
- Record equipment quantities and hire duration.
- Confirm equipment handover.
- Record full or partial equipment returns.
- Record cash payments.
- View equipment availability and hiring records.

### Rental calculation

Hire charge = Quantity × Daily price × Number of hire days.

Example:

100 chairs × UGX 500 × 3 days = UGX 150,000.

The price is saved on each hiring record so changing the current price does not alter previous customer charges.

### Installation

1. Create a PostgreSQL database.
2. Copy `.env.example` to `.env` for local development.
3. Add your database connection string to `DATABASE_URL`.
4. Set a strong private `SESSION_SECRET`.
5. Run `npm install`.
6. Run `npm start`.
7. Open `http://localhost:3000/setup`.
8. Create the first Admin account.
9. Sign in and configure the equipment stock and prices.
10. Create staff accounts from the Admin dashboard.

### Render deployment

Build command:

npm install

Start command:

npm start

Add these environment variables in Render:

- DATABASE_URL
- SESSION_SECRET
- NODE_ENV=production

After deployment, open `/setup` once to create the first Admin account.

### Important business rules

- A booking reserves the equipment so it cannot be double-booked.
- A handover confirms that equipment has physically left the business.
- Only the quantity physically received back is marked as returned.
- Partial returns are supported.
- Payments and equipment returns are independent.
- All payments are recorded as cash.
- Staff cannot access Admin-only routes.

### Security

- Passwords are stored as bcrypt hashes.
- Staff and Admin access are separated on the server.
- Database credentials must remain private.
- Use HTTPS and back up the database regularly.
