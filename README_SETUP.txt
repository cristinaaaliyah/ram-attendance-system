RAM ATTENDANCE SYSTEM - SETUP

1. Put app.py, index.html, requirements.txt, and .env in the same folder.
2. Install packages:
   python -m pip install -r requirements.txt
3. Configure .env (copy .env.example and fill in your actual values):
   SUPABASE_URL = Project URL
   SUPABASE_PUBLISHABLE_KEY = publishable key
   SUPABASE_SECRET_KEY = server-only Secret key from Supabase API Keys
   The secret key must stay only in .env on the server. Never put it in index.html,
   JavaScript, GitHub, or send it in chat.
4. In Supabase Dashboard > SQL Editor, run supabase_schema.sql.
5. In Supabase Authentication settings, decide whether email confirmation is enabled.
   If enabled, users must confirm their email before signing in.
6. Run from this folder:
   python -m uvicorn app:app --reload
7. Open http://127.0.0.1:8000 (do not open index.html directly).

FEATURE CONNECTIONS
- Signup/login: Supabase Auth.
- Student list/add: public.students through the protected FastAPI backend.
- Attendance check-in/status: public.attendance through the protected backend.
- Dashboard/reports/NLP answers: populated from the database-loaded student list.
- Section/block values are converted to uppercase and validated as A-Z, 0-9, and hyphen.
- QR scanner runs in the browser on localhost; scan a student assigned to the active room.

IMPORTANT
- The current HTML signup form creates a staff/teacher login account in Supabase Auth.
  Students are added using the Add Student form with Student ID, name, course, section/block,
  and room. This matches the existing professor dashboard design.
- The .env supplied earlier contains only the Project URL and publishable key. Database
  writes require the server-only Supabase Secret key. Add it locally to .env; do not share it.
- Existing localStorage demo users/students were removed. Supabase is now the source of truth.
