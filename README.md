# Personal Finance Tracker

A polished full-stack personal finance dashboard built for the assignment. It includes JWT authentication, role-based access control, transaction CRUD, analytics, pagination, Redis-ready caching, rate limiting, and an OpenAPI endpoint.

## Stack

- Frontend: React 18, Vite, Recharts, React Router, React Context/hooks
- Backend: Node.js, Express, JWT, Zod, Helmet, express-rate-limit
- Data: PostgreSQL-ready repository with an in-memory demo fallback
- Cache: Redis-ready cache with an in-memory fallback

## Run locally

```bash
npm install
npm run dev
```

The UI is at `http://localhost:5173` and the API is at `http://localhost:4000`.

Optional environment variables are documented in `backend/.env.example`. Without PostgreSQL or Redis, the app automatically uses a seeded in-memory data store so all demo flows still work.

## Demo accounts

| Role | Email | Password |
|---|---|---|
| Admin | admin@finance.local | Admin123! |
| User | user@finance.local | User123! |
| Read-only | viewer@finance.local | Viewer123! |

## API

OpenAPI JSON is available at `GET /api/docs`. Health and cache metrics are available at `GET /api/health` and `GET /api/metrics`.

## Assignment coverage

- Auth: registration, login, JWT protected routes
- RBAC: `admin`, `user`, and `read-only` permissions enforced server-side and reflected in the UI
- Transactions: create, edit, delete, search, category/type/date filtering, and pagination
- Analytics: monthly trend, income vs expense, category distribution, totals, and savings rate
- Performance: route lazy-loading, memoized derived data, callback-based handlers, API caching, rate limits, and virtualized transaction table rendering
