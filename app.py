from datetime import datetime, timedelta
import os
from pathlib import Path
import re
from typing import Optional
from zoneinfo import ZoneInfo

MANILA_TZ = ZoneInfo("Asia/Manila")


def manila_now() -> datetime:
    return datetime.now(MANILA_TZ)

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, EmailStr, Field
from supabase import Client, create_client

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_PUBLISHABLE_KEY = os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
SUPABASE_SERVICE_ROLE_KEY = (
    os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    or os.getenv("SUPABASE_SECRET_KEY", "").strip()
)

if not SUPABASE_URL or not SUPABASE_PUBLISHABLE_KEY:
    raise RuntimeError(
        "Missing SUPABASE_URL or SUPABASE_PUBLISHABLE_KEY. "
        "Create a .env file using .env.example."
    )

auth_client: Client = create_client(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY)

db_client: Optional[Client] = (
    create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
    if SUPABASE_SERVICE_ROLE_KEY else None
)

app = FastAPI(title="School Attendance System API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def database() -> Client:
    if db_client is None:
        raise HTTPException(
            status_code=500,
            detail="Database access is not configured. Add SUPABASE_SERVICE_ROLE_KEY to your environment variables."
        )
    return db_client


def normalize_prof_email(email: Optional[str]) -> str:
    return (email or "").strip().lower()


def validate_student_digits(student_no: str) -> str:
    clean = student_no.strip()
    digits = re.sub(r"\D", "", clean)
    if not digits or len(digits) > 10:
        raise HTTPException(
            status_code=400,
            detail="Student ID must contain up to 10 numbers (example: 2024-113678)."
        )
    return clean


def format_natural_names(names: list[str]) -> str:
    clean = [n.strip() for n in names if n and n.strip()]
    if not clean:
        return ""
    if len(clean) == 1:
        return clean[0]
    if len(clean) == 2:
        return f"{clean[0]} and {clean[1]}"
    return f"{', '.join(clean[:-1])}, and {clean[-1]}"


def format_time_12h(iso_val: Optional[str]) -> str:
    if not iso_val:
        return ""
    try:
        dt = datetime.fromisoformat(str(iso_val).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=MANILA_TZ)
        return dt.astimezone(MANILA_TZ).strftime("%I:%M %p").lstrip("0")
    except Exception:
        return str(iso_val)


class AuthRequest(BaseModel):
    mode: str
    full_name: Optional[str] = None
    email: EmailStr
    password: str = Field(min_length=6)
    role: Optional[str] = "prof"


class StudentRequest(BaseModel):
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str = "ICS-01-502P"
    qr_payload: Optional[str] = None
    prof_email: Optional[str] = None


class UpdateStudentRequest(BaseModel):
    original_student_no: str
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str = "ICS-01-502P"
    prof_email: Optional[str] = None


class DeleteStudentRequest(BaseModel):
    student_no: str
    block_code: Optional[str] = None
    recorded_date: Optional[str] = None
    delete_student_profile: bool = False
    prof_email: Optional[str] = None


class CheckInRequest(BaseModel):
    student_no: str
    block_code: str = "ICS-01-502P"
    recorded_date: str
    action: str
    full_name: Optional[str] = None
    course: str = "BSIT"
    prof_email: Optional[str] = None
    auto_create: bool = True


@app.get("/")
def home():
    html_file = BASE_DIR / "index.html"
    if not html_file.exists():
        raise HTTPException(status_code=404, detail="index.html was not found beside app.py")
    return FileResponse(html_file)


@app.post("/api/auth.php")
def auth(payload: AuthRequest):
    try:
        mode = payload.mode.lower().strip()
        clean_email = str(payload.email).strip().lower()
        clean_name = (payload.full_name or "").strip()
        clean_role = (payload.role or "prof").lower().strip()
        if clean_role not in {"student", "prof"}:
            clean_role = "prof"

        client = database()

        if mode == "signup":
            resolved_name = clean_name or clean_email.split("@")[0]

            created = client.auth.admin.create_user({
                "email": clean_email,
                "password": payload.password,
                "email_confirm": True,
                "user_metadata": {
                    "full_name": resolved_name,
                    "role": clean_role
                }
            })
            user = created.user
            if not user:
                raise HTTPException(status_code=400, detail="Signup was not completed.")

            if clean_role == "prof":
                try:
                    client.table("professors").upsert({
                        "auth_user_id": str(user.id),
                        "full_name": resolved_name,
                        "email": clean_email,
                        "role": "prof"
                    }, on_conflict="email").execute()
                except Exception:
                    pass

            return {
                "ok": True,
                "message": "Account created. You can sign in now.",
                "requires_email_confirmation": False,
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": resolved_name,
                    "role": clean_role
                }
            }

        if mode == "login":
            result = auth_client.auth.sign_in_with_password({
                "email": clean_email,
                "password": payload.password
            })
            user = result.user
            if not user:
                raise HTTPException(status_code=401, detail="Invalid email or password.")

            meta = user.user_metadata or {}
            resolved_role = meta.get("role") or clean_role
            resolved_name = (
                meta.get("full_name")
                or clean_name
                or (user.email or clean_email).split("@")[0]
            )

            try:
                prof_check = (
                    client.table("professors")
                    .select("*")
                    .eq("email", clean_email)
                    .limit(1)
                    .execute()
                )
                if prof_check.data:
                    resolved_role = "prof"
                    resolved_name = prof_check.data[0].get("full_name") or resolved_name
                    client.table("professors").update({
                        "last_login_at": datetime.now().astimezone().isoformat()
                    }).eq("email", clean_email).execute()
                elif resolved_role == "prof":
                    client.table("professors").upsert({
                        "auth_user_id": str(user.id),
                        "full_name": resolved_name,
                        "email": clean_email,
                        "role": "prof",
                        "last_login_at": datetime.now().astimezone().isoformat()
                    }, on_conflict="email").execute()
            except Exception:
                pass

            return {
                "ok": True,
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": resolved_name,
                    "role": resolved_role
                },
                "access_token": result.session.access_token if result.session else None
            }

        raise HTTPException(status_code=400, detail="mode must be 'signup' or 'login'")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/add_student.php")
def add_student(payload: StudentRequest):
    try:
        student_no = validate_student_digits(payload.student_no)
        clean_block = (payload.block_code or "ICS-01-502P").strip().upper()
        prof_email = normalize_prof_email(payload.prof_email)
        row_data = {
            "student_no": student_no,
            "full_name": payload.full_name.strip(),
            "course": payload.course.strip(),
            "block_code": clean_block,
            "qr_payload": (payload.qr_payload or student_no).strip(),
        }
        if prof_email:
            row_data["prof_email"] = prof_email
        result = database().table("students").upsert(row_data, on_conflict="student_no").execute()
        return {"ok": True, "student": result.data[0] if result.data else None}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/update_student.php")
def update_student(payload: UpdateStudentRequest):
    try:
        client = database()
        orig_no = payload.original_student_no.strip()
        new_no = validate_student_digits(payload.student_no)
        clean_block = (payload.block_code or "ICS-01-502P").strip().upper()
        prof_email = normalize_prof_email(payload.prof_email)

        existing = (
            client.table("students")
            .select("id")
            .eq("student_no", orig_no)
            .limit(1)
            .execute()
        )

        update_fields = {
            "student_no": new_no,
            "full_name": payload.full_name.strip(),
            "course": payload.course.strip(),
            "block_code": clean_block,
            "qr_payload": new_no
        }
        if prof_email:
            update_fields["prof_email"] = prof_email

        if existing.data:
            result = (
                client.table("students")
                .update(update_fields)
                .eq("student_no", orig_no)
                .execute()
            )
            if orig_no != new_no:
                client.table("attendance").update({"student_no": new_no, "block_code": clean_block}).eq("student_no", orig_no).execute()
            else:
                client.table("attendance").update({"block_code": clean_block}).eq("student_no", new_no).execute()
        else:
            result = (
                client.table("students")
                .upsert(update_fields, on_conflict="student_no")
                .execute()
            )

        return {"ok": True, "student": result.data[0] if result.data else None}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/delete_student.php")
def delete_student(payload: DeleteStudentRequest):
    try:
        client = database()
        sno = payload.student_no.strip()
        if not sno:
            raise HTTPException(status_code=400, detail="student_no is required.")

        att_query = client.table("attendance").delete().eq("student_no", sno)
        if payload.block_code and payload.block_code.strip():
            att_query = att_query.eq("block_code", payload.block_code.strip().upper())
        if payload.recorded_date and payload.recorded_date.strip():
            att_query = att_query.eq("recorded_date", payload.recorded_date.strip())
        att_query.execute()

        if payload.delete_student_profile:
            client.table("students").delete().eq("student_no", sno).execute()

        return {"ok": True, "message": "Record deleted."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/save_checkin.php")
def save_checkin(payload: CheckInRequest):
    allowed = {"Present", "Late", "Absent"}
    if payload.action not in allowed:
        raise HTTPException(status_code=400, detail="action must be Present, Late, or Absent")

    try:
        client = database()
        clean_student_no = validate_student_digits(payload.student_no)
        clean_block = (payload.block_code or "ICS-01-502P").strip().upper()
        prof_email = normalize_prof_email(payload.prof_email)

        student_result = (
            client.table("students")
            .select("id")
            .eq("student_no", clean_student_no)
            .limit(1)
            .execute()
        )

        if not student_result.data:
            if not payload.auto_create:
                raise HTTPException(status_code=404, detail="Student ID was not found.")

            student_upsert = {
                "student_no": clean_student_no,
                "full_name": (payload.full_name or f"Student {clean_student_no}").strip(),
                "course": (payload.course or "BSIT").strip(),
                "block_code": clean_block,
                "qr_payload": clean_student_no
            }
            if prof_email:
                student_upsert["prof_email"] = prof_email

            created_student = (
                client.table("students")
                .upsert(student_upsert, on_conflict="student_no")
                .execute()
            )
            if not created_student.data:
                raise HTTPException(status_code=400, detail="Failed to register scanned student.")
            student_id = created_student.data[0]["id"]
        else:
            student_id = student_result.data[0]["id"]
            update_payload = {"block_code": clean_block}
            if payload.full_name and not payload.full_name.startswith("Student "):
                update_payload["full_name"] = payload.full_name.strip()
            if payload.course:
                update_payload["course"] = payload.course.strip()
            if prof_email:
                update_payload["prof_email"] = prof_email
            client.table("students").update(update_payload).eq("id", student_id).execute()

        att_payload = {
            "student_id": student_id,
            "student_no": clean_student_no,
            "block_code": clean_block,
            "recorded_date": payload.recorded_date,
            "status": payload.action,
            "time_in": manila_now().isoformat() if payload.action in {"Present", "Late"} else None
        }
        if prof_email:
            att_payload["prof_email"] = prof_email

        client.table("attendance").upsert(
            att_payload,
            on_conflict="student_no,recorded_date"
        ).execute()

        return {"ok": True, "message": "Attendance saved."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/assistant.php")
def assistant(
    prompt: str = Query(default=""),
    block: str = Query(default=""),
    room: str = Query(default=""),
    prof_email: str = Query(default="")
):
    clean_prompt = prompt.strip()
    if not clean_prompt:
        return {"ok": False, "reply": "Ask me anything about attendance, blocks, or students."}

    try:
        client = database()
        clean_prof = normalize_prof_email(prof_email)
        lower = clean_prompt.lower()
        now_local = manila_now()
        today_label = now_local.strftime("%d %b %y")
        yesterday_label = (now_local - timedelta(days=1)).strftime("%d %b %y")

        # 1. Help / Commands
        if re.search(r"\b(help|commands|what can you do|how do you work)\b", lower):
            return {
                "ok": True,
                "reply": (
                    "You can ask me direct questions like: "
                    "\"Who's present today?\", \"Who's absent in ICS-01-502P?\", "
                    "\"Is Rouel Dimagiba present?\", \"How many are late?\", "
                    "\"Who arrived first?\", or \"Attendance summary today\"."
                )
            }

        # 2. Late policy / grace period rule
        if re.search(r"\b(late policy|grace period|15 min|how is late|session rule)\b", lower):
            return {
                "ok": True,
                "reply": "Students who scan within 15 minutes after Start Session are marked Present; scans after 15 minutes are marked Late."
            }

        # 3. Scope Guard
        out_of_scope_match = re.search(
            r"\b(weather|forecast|recipe|cook|movie|song|lyrics|joke|president|news|sports|basketball|nba|math|solve|equation|capital of|history of|physics|chemistry|translate)\b",
            lower
        )
        has_system_term = re.search(
            r"\b(attendance|present|late|absent|block|student|id|qr|scan|check.?in|session|report|calendar|date|time|today|yesterday|rate|percent|summary|qq|quick query)\b",
            lower
        )
        if out_of_scope_match and not has_system_term:
            return {
                "ok": True,
                "reply": "I can only answer questions about attendance records, blocks, student check-ins, and class sessions."
            }

        # 4. Date / Time
        if re.search(r"\b(date today|what day|what date)\b", lower):
            return {
                "ok": True,
                "reply": f"Today is {now_local.strftime('%A, %B %d, %Y')} ({today_label})."
            }
        if re.search(r"\b(what time|current time|time now|clock)\b", lower):
            return {
                "ok": True,
                "reply": f"The current time is {now_local.strftime('%I:%M %p').lstrip('0')}."
            }

        # Load prof-scoped data
        st_query = client.table("students").select("*")
        att_query = client.table("attendance").select("*").order("id", desc=False)
        if clean_prof and clean_prof != "guest_prof":
            st_query = st_query.eq("prof_email", clean_prof)
            att_query = att_query.eq("prof_email", clean_prof)

        students_rows = st_query.execute().data or []
        att_rows = att_query.execute().data or []

        if not students_rows and not att_rows:
            return {
                "ok": True,
                "reply": "No student or attendance records are saved under your account yet."
            }

        # 5. Date Scope (Today vs Yesterday vs Explicit Date)
        is_yesterday = bool(re.search(r"\byesterday\b", lower))
        date_match = re.search(r"\b(\d{2}\s+[a-z]{3}\s+\d{2})\b", clean_prompt, re.IGNORECASE)
        if is_yesterday:
            target_date_label = yesterday_label
            when_phrase = "yesterday"
        elif date_match:
            target_date_label = date_match.group(1).title()
            when_phrase = f"on {target_date_label}"
        else:
            target_date_label = today_label
            when_phrase = "today"

        # 6. Block Scope
        ask_all_blocks = bool(re.search(r"\b(all blocks|every block|overall|across blocks)\b", lower))
        block_match = re.search(r"\b([a-z]{2,6}-\d{2}-[a-z0-9]{2,6})\b", clean_prompt, re.IGNORECASE)
        fallback_block = (block or room or "").strip().upper()
        target_block = "" if ask_all_blocks else (block_match.group(1).upper() if block_match else fallback_block)
        in_block_phrase = f" in Block {target_block}" if target_block else ""

        # List blocks query
        if re.search(r"\b(what blocks|which blocks|list blocks|list of blocks|recorded blocks)\b", lower) and not re.search(r"\b(present|late|absent|summary|rate)\b", lower):
            blocks_set = sorted({
                str(r.get("block_code") or "").strip().upper()
                for r in (students_rows + att_rows)
                if str(r.get("block_code") or "").strip()
            })
            if not blocks_set:
                return {"ok": True, "reply": "No blocks are recorded yet."}
            return {"ok": True, "reply": f"Your recorded blocks are {format_natural_names(blocks_set)}."}

        # Build roster map
        students_by_sno = {}
        for s in students_rows:
            sno = str(s.get("student_no", "")).strip()
            if sno:
                students_by_sno[sno] = {
                    "student_no": sno,
                    "full_name": (s.get("full_name") or sno).strip(),
                    "course": (s.get("course") or "BSIT").strip(),
                    "block_code": str(s.get("block_code") or "").strip().upper()
                }

        # Filter attendance by date and block
        date_att = [
            r for r in att_rows
            if str(r.get("recorded_date", "")).strip().lower() == target_date_label.lower()
        ]
        if not date_att and when_phrase == "today":
            # Fallback to latest recorded rows per student if today's date string differs
            date_att = att_rows

        latest_by_sno = {}
        for r in date_att:
            sno = str(r.get("student_no", "")).strip()
            r_blk = str(r.get("block_code") or "").strip().upper()
            if not sno:
                continue
            if target_block and r_blk != target_block:
                continue
            st_meta = students_by_sno.get(sno, {})
            latest_by_sno[sno] = {
                "student_no": sno,
                "full_name": st_meta.get("full_name") or sno,
                "course": st_meta.get("course") or "BSIT",
                "block_code": r_blk or st_meta.get("block_code") or "",
                "status": r.get("status") or "Absent",
                "time_in": format_time_12h(r.get("time_in"))
            }

        if when_phrase == "today":
            for sno, st_meta in students_by_sno.items():
                if target_block and st_meta["block_code"] != target_block:
                    continue
                if sno not in latest_by_sno:
                    latest_by_sno[sno] = {
                        "student_no": sno,
                        "full_name": st_meta["full_name"],
                        "course": st_meta["course"],
                        "block_code": st_meta["block_code"],
                        "status": "Absent",
                        "time_in": ""
                    }

        records = list(latest_by_sno.values())

        # 7. Specific Student Query (searches full student pool if not in active block)
        all_pool = dict(latest_by_sno)
        for sno, st_meta in students_by_sno.items():
            if sno not in all_pool:
                all_pool[sno] = {
                    "student_no": sno,
                    "full_name": st_meta["full_name"],
                    "course": st_meta["course"],
                    "block_code": st_meta["block_code"],
                    "status": "Absent",
                    "time_in": ""
                }

        stop_words = {
            "who", "whos", "whose", "what", "when", "where", "how", "is", "are", "was", "were",
            "the", "and", "for", "with", "from", "status", "student", "students", "block",
            "present", "late", "absent", "today", "yesterday", "report", "summary", "attendance",
            "time", "rate", "check", "find", "tell", "show", "list", "all", "did", "arrive"
        }
        q_tokens = [
            tok for tok in re.split(r"[^a-z0-9-]+", lower)
            if len(tok) >= 3 and tok not in stop_words
        ]

        matched_students = []
        for rec in all_pool.values():
            sno_low = rec["student_no"].lower()
            name_low = rec["full_name"].lower()
            if sno_low in lower or (len(name_low) >= 3 and name_low in lower):
                matched_students.append(rec)
            elif q_tokens:
                name_parts = [p for p in re.split(r"[^a-z0-9-]+", name_low) if len(p) >= 3]
                if any(qt in name_parts for qt in q_tokens):
                    matched_students.append(rec)

        if matched_students and not re.search(r"\b(all students|everyone|roster)\b", lower):
            if len(matched_students) == 1:
                m = matched_students[0]
                st_word = m["status"].lower()
                time_clause = f" at {m['time_in']}" if m["time_in"] else ""
                blk_clause = f" in Block {m['block_code']}" if m["block_code"] else ""
                return {
                    "ok": True,
                    "reply": f"{m['full_name']} is {st_word} {when_phrase}{time_clause}{blk_clause}."
                }
            parts = [
                f"{m['full_name']} is {m['status'].lower()}"
                for m in matched_students
            ]
            return {"ok": True, "reply": f"{format_natural_names(parts)} {when_phrase}."}

        if not records:
            return {
                "ok": True,
                "reply": f"No attendance records were found{in_block_phrase} {when_phrase}."
            }

        # 8. Earliest / Latest arrival
        if re.search(r"\b(earliest|first to arrive|first student|arrived first)\b", lower):
            timed = [r for r in records if r["time_in"]]
            if not timed:
                return {"ok": True, "reply": f"No one has checked in with a recorded time{in_block_phrase} {when_phrase}."}
            first = timed[0]
            return {
                "ok": True,
                "reply": f"{first['full_name']} arrived first{in_block_phrase} {when_phrase} at {first['time_in']} ({first['status']})."
            }

        if re.search(r"\b(latest|last to arrive|last student|arrived last)\b", lower):
            timed = [r for r in records if r["time_in"]]
            if not timed:
                return {"ok": True, "reply": f"No one has checked in with a recorded time{in_block_phrase} {when_phrase}."}
            last = timed[-1]
            return {
                "ok": True,
                "reply": f"{last['full_name']} was the latest to check in{in_block_phrase} {when_phrase} at {last['time_in']} ({last['status']})."
            }

        present_names = [r["full_name"] for r in records if r["status"] == "Present"]
        late_names = [r["full_name"] for r in records if r["status"] == "Late"]
        absent_names = [r["full_name"] for r in records if r["status"] == "Absent"]
        total = len(records)

        # 9. Direct Status Answers ("Rouel Dimagiba is present today.")
        if re.search(r"\babsent\b", lower):
            if not absent_names:
                return {"ok": True, "reply": f"No one is absent{in_block_phrase} {when_phrase}."}
            verb = "is" if len(absent_names) == 1 else "are"
            return {
                "ok": True,
                "reply": f"{format_natural_names(absent_names)} {verb} absent{in_block_phrase} {when_phrase}."
            }

        if re.search(r"\blate\b", lower):
            if not late_names:
                return {"ok": True, "reply": f"No one is late{in_block_phrase} {when_phrase}."}
            verb = "is" if len(late_names) == 1 else "are"
            return {
                "ok": True,
                "reply": f"{format_natural_names(late_names)} {verb} late{in_block_phrase} {when_phrase}."
            }

        if re.search(r"\b(present|on time|here|attended)\b", lower):
            if not present_names:
                return {"ok": True, "reply": f"No one is present{in_block_phrase} {when_phrase}."}
            verb = "is" if len(present_names) == 1 else "are"
            return {
                "ok": True,
                "reply": f"{format_natural_names(present_names)} {verb} present{in_block_phrase} {when_phrase}."
            }

        # 10. Full Roster
        if re.search(r"\b(list|roster|all students|everyone)\b", lower):
            all_names = [r["full_name"] for r in records]
            return {
                "ok": True,
                "reply": f"There are {total} student(s){in_block_phrase}: {format_natural_names(all_names)}."
            }

        # 11. Summary / Rate / Counts
        rate = round(((len(present_names) + len(late_names)) / total) * 100) if total > 0 else 0
        p_text = format_natural_names(present_names) if present_names else "none"
        l_text = format_natural_names(late_names) if late_names else "none"
        a_text = format_natural_names(absent_names) if absent_names else "none"
        return {
            "ok": True,
            "reply": (
                f"Attendance{in_block_phrase} {when_phrase} is at {rate}% ({total} total) — "
                f"Present ({len(present_names)}): {p_text}; "
                f"Late ({len(late_names)}): {l_text}; "
                f"Absent ({len(absent_names)}): {a_text}."
            )
        }
    except Exception:
        return {
            "ok": True,
            "reply": "Unable to read database records right now. Please check your connection and try again."
        }


@app.get("/api/students")
def list_students(
    prof_email: str = Query(default=""),
    recorded_date: str = Query(default="")
):
    try:
        client = database()
        clean_prof = normalize_prof_email(prof_email)
        clean_date = recorded_date.strip()
        if not clean_prof:
            return {"ok": True, "students": [], "attendance": []}

        students_res = (
            client.table("students")
            .select("*")
            .eq("prof_email", clean_prof)
            .order("full_name")
            .execute()
        )
        att_query = (
            client.table("attendance")
            .select("*")
            .eq("prof_email", clean_prof)
        )
        if clean_date:
            att_query = att_query.eq("recorded_date", clean_date)

        attendance_res = att_query.order("id", desc=False).execute()
        return {
            "ok": True,
            "students": students_res.data or [],
            "attendance": attendance_res.data or []
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class StudentPortalProfileRequest(BaseModel):
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str


@app.post("/api/student_profile")
def save_student_portal_profile(payload: StudentPortalProfileRequest):
    try:
        student_no = validate_student_digits(payload.student_no)
        clean_block = payload.block_code.strip().upper()
        if not clean_block:
            raise HTTPException(status_code=400, detail="Block is required.")

        row_data = {
            "student_no": student_no,
            "full_name": payload.full_name.strip(),
            "course": (payload.course or "BSIT").strip(),
            "block_code": clean_block,
            "qr_payload": student_no,
        }
        result = database().table("students").upsert(row_data, on_conflict="student_no").execute()
        return {"ok": True, "student": result.data[0] if result.data else None}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))