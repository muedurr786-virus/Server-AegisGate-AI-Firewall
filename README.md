# AegisGate AI Firewall — Installation & Run Guide

AegisGate is a full-stack real-time AI firewall with role-separated **Admin** and **Agent** access, Light/Night theme support, deterministic fast-path inspection, and Gemini AI payload analysis.

---

## Requirements

- **Node.js 20+** (Node **22+** recommended)
- **npm** (included with Node.js)
- A **Google Gemini API key** (`GEMINI_API_KEY`) for AI payload inspection and AI rule synthesis

---

## Step 1: Configure Environment Variables

1. Open a terminal inside the extracted project folder.
2. Copy `.env.example` to `.env`:
   - **macOS / Linux:**
     ```bash
     cp .env.example .env
     ```
   - **Windows (PowerShell):**
     ```powershell
     Copy-Item .env.example .env
     ```
3. Edit `.env`:
   ```env
   GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
   APP_URL="http://localhost:3000"

   # Optional: leave blank to create your Primary Admin ID on the first-run Login screen
   ADMIN_ID=
   ADMIN_PASSWORD=
   ```

---

## Step 2: Install Dependencies

```bash
npm install
```

---

## Step 3: Run the Software

### Development Mode
```bash
npm run dev
```

### Production Mode
```bash
npm run build
NODE_ENV=production npx tsx server.ts
```

Then open **`http://localhost:3000`** in your browser.

---

## Step 4: Admin Setup & Agent Authorization

1. On first launch (when `ADMIN_ID` and `ADMIN_PASSWORD` are not set in `.env`), the Login Page shows **Create Primary Admin ID**. Enter an Admin ID and a password (minimum 8 characters).
2. After signing in as **Admin**, you land in **Admin View**, where you can:
   - **Add Authorized Agents** with an **Agent ID** and **Password**
   - **Authorize / Revoke** existing Agent IDs
   - **Reset Passwords** or **Delete** Agent accounts
   - Switch firewall protection modes (`Safe Enforce`, `Monitor Only`, `Strict Prevention`)
   - Download a clean `.zip` copy of the source code
3. **Agent Sign-In:** Agents sign in on the Login Page using their Admin-issued ID and password. Agents only see monitoring and safe maintenance controls (**Live Traffic**, **Protection Rules** read-only, **System Safety** bypass/circuit-breaker reset, and **AI Inspector**).
