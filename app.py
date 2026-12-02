from datetime import datetime
import os
from pathlib import Path
import re
from typing import Optional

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

app = FastAPI(title="School Attendance System API", version="1.0.0")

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
    block_code: str = ""
    room_code: str = ""
    qr_payload: Optional[str] = None
    prof_email: Optional[str] = None


class UpdateStudentRequest(BaseModel):
    original_student_no: str
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str = ""
    room_code: str = ""
    prof_email: Optional[str] = None


class DeleteStudentRequest(BaseModel):
    student_no: str
    room_code: Optional[str] = None
    recorded_date: Optional[str] = None
    delete_student_profile: bool = False
    prof_email: Optional[str] = None


class CheckInRequest(BaseModel):
    student_no: str
    room_code: str
    recorded_date: str
    action: str
    full_name: Optional[str] = None
    course: str = "BSIT"
    block_code: str = "ICS-01-502P"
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
        clean_block = (payload.block_code or payload.room_code or "ICS-01-502P").strip().upper()
        prof_email = normalize_prof_email(payload.prof_email)
        row_data = {
            "student_no": student_no,
            "full_name": payload.full_name.strip(),
            "course": payload.course.strip(),
            "block_code": clean_block,
            "room_code": clean_block,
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
        clean_block = (payload.block_code or payload.room_code or "ICS-01-502P").strip().upper()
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
            "room_code": clean_block,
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
                client.table("attendance").update({"student_no": new_no}).eq("student_no", orig_no).execute()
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
        if payload.room_code and payload.room_code.strip():
            att_query = att_query.eq("room_code", payload.room_code.strip().upper())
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
        clean_block = (payload.block_code or payload.room_code or "ICS-01-502P").strip().upper()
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
                "room_code": clean_block,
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
            update_payload = {
                "block_code": clean_block,
                "room_code": clean_block,
            }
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
            "room_code": clean_block,
            "block_code": clean_block,
            "recorded_date": payload.recorded_date,
            "status": payload.action,
            "time_in": datetime.now().astimezone().isoformat() if payload.action in {"Present", "Late"} else None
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
    room: str = Query(default=""),
    prof_email: str = Query(default="")
):
    clean_prompt = prompt.strip()
    if not clean_prompt:
        return {"ok": False, "reply": "Please enter a question about attendance, blocks, sessions, or students."}
    try:
        client = database()
        clean_prof = normalize_prof_email(prof_email)

        st_query = client.table("students").select("*")
        att_query = client.table("attendance").select("*").order("id", desc=False)
        if clean_prof:
            st_query = st_query.eq("prof_email", clean_prof)
            att_query = att_query.eq("prof_email", clean_prof)

        students_rows = st_query.execute().data or []
        att_rows = att_query.execute().data or []

        lower = clean_prompt.lower()
        out_of_scope_match = re.search(
            r"\b(weather|forecast|recipe|cook|movie|song|lyrics|joke|president|news|sports|basketball|nba|math|solve|equation|capital of|history of|physics|chemistry|translate)\b",
            lower
        )
        has_system_term = re.search(
            r"\b(attendance|present|late|absent|block|student|id|qr|scan|check.?in|session|report|calendar|date|time|today|rate|percent|summary)\b",
            lower
        )
        if out_of_scope_match and not has_system_term:
            return {
                "ok": True,
                "reply": (
                    "That question is outside the scope of this Attendance AI Assistant. "
                    "I can only answer questions related to attendance records, blocks, student check-ins, "
                    "session rules (15-minute late window), reports, and current system date/time."
                )
            }

        now_local = datetime.now().astimezone()
        if re.search(r"\b(date today|what day|what date)\b", lower):
            return {
                "ok": True,
                "reply": f"Today is {now_local.strftime('%A, %B %d, %Y')} ({now_local.strftime('%d %b %y')})."
            }
        if re.search(r"\b(what time|current time|clock)\b", lower):
            return {
                "ok": True,
                "reply": f"Current local time is {now_local.strftime('%I:%M %p')} on {now_local.strftime('%d %b %y')}."
            }

        if not students_rows and not att_rows:
            return {
                "ok": True,
                "reply": "No student or attendance records are found yet under your account, so I cannot provide counts or student status yet."
            }

        name_by_sno = {
            str(s.get("student_no", "")).strip(): s.get("full_name") or str(s.get("student_no", "")).strip()
            for s in students_rows if s.get("student_no")
        }

        block_match = re.search(r"\b([a-z]{2,6}-\d{2}-[a-z0-9]{2,6})\b", clean_prompt, re.IGNORECASE)
        target_block = block_match.group(1).upper() if block_match else room.strip().upper()

        filtered_att = [
            r for r in att_rows
            if not target_block
            or str(r.get("block_code") or r.get("room_code") or "").strip().upper() == target_block
        ]

        latest_per_student = {}
        for r in filtered_att:
            sno = str(r.get("student_no", "")).strip()
            if sno:
                latest_per_student[sno] = r

        for s in students_rows:
            sno = str(s.get("student_no", "")).strip()
            s_blk = str(s.get("block_code") or s.get("room_code") or "").strip().upper()
            if sno and (not target_block or s_blk == target_block) and sno not in latest_per_student:
                latest_per_student[sno] = {"student_no": sno, "status": "Absent", "block_code": s_blk}

        present_names = [
            name_by_sno.get(sno, sno)
            for sno, rec in latest_per_student.items()
            if rec.get("status") == "Present"
        ]
        late_names = [
            name_by_sno.get(sno, sno)
            for sno, rec in latest_per_student.items()
            if rec.get("status") == "Late"
        ]
        absent_names = [
            name_by_sno.get(sno, sno)
            for sno, rec in latest_per_student.items()
            if rec.get("status") == "Absent"
        ]

        scope_label = f"Block {target_block}" if target_block else "your recorded blocks"
        if "absent" in lower:
            if not absent_names:
                return {"ok": True, "reply": f"No absent students recorded in {scope_label}."}
            return {"ok": True, "reply": f"Absent in {scope_label} ({len(absent_names)}): {', '.join(absent_names)}."}
        if "late" in lower:
            if not late_names:
                return {"ok": True, "reply": f"No late students recorded in {scope_label}."}
            return {"ok": True, "reply": f"Late in {scope_label} ({len(late_names)}): {', '.join(late_names)}."}
        if "present" in lower or "who" in lower:
            if not present_names:
                return {"ok": True, "reply": f"No present students recorded in {scope_label}."}
            return {"ok": True, "reply": f"Present in {scope_label} ({len(present_names)}): {', '.join(present_names)}."}

        total = len(latest_per_student)
        rate = round(((len(present_names) + len(late_names)) / total) * 100) if total > 0 else 0
        return {
            "ok": True,
            "reply": (
                f"{scope_label} summary ({rate}% attendance rate) — Present ({len(present_names)}): "
                f"{', '.join(present_names) if present_names else 'None'}; "
                f"Late ({len(late_names)}): {', '.join(late_names) if late_names else 'None'}; "
                f"Absent ({len(absent_names)}): {', '.join(absent_names) if absent_names else 'None'}."
            )
        }
    except Exception:
        return {
            "ok": True,
            "reply": "Unable to query database records right now. Please check your connection or ask within attendance system scope."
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
            "room_code": clean_block,
            "qr_payload": student_no,
        }
        result = database().table("students").upsert(row_data, on_conflict="student_no").execute()
        return {"ok": True, "student": result.data[0] if result.data else None}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))