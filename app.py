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
            detail="Database access is not configured. Add SUPABASE_SERVICE_ROLE_KEY to your local .env file."
        )
    return db_client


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
    room_code: str
    qr_payload: Optional[str] = None


class UpdateStudentRequest(BaseModel):
    original_student_no: str
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str = ""
    room_code: str


class DeleteStudentRequest(BaseModel):
    student_no: str
    room_code: Optional[str] = None
    recorded_date: Optional[str] = None
    delete_student_profile: bool = False


class CheckInRequest(BaseModel):
    student_no: str
    room_code: str
    recorded_date: str
    action: str
    full_name: Optional[str] = None
    course: str = "BSIT"
    block_code: str = "ICS-01-502P"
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
                client.table("professors").upsert({
                    "auth_user_id": str(user.id),
                    "full_name": resolved_name,
                    "email": clean_email,
                    "role": "prof"
                }, on_conflict="email").execute()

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
        student_no = payload.student_no.strip()
        clean_block = payload.block_code.strip().upper()
        result = database().table("students").upsert({
            "student_no": student_no,
            "full_name": payload.full_name.strip(),
            "course": payload.course.strip(),
            "block_code": clean_block,
            "room_code": payload.room_code.strip(),
            "qr_payload": (payload.qr_payload or student_no).strip()
        }, on_conflict="student_no").execute()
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
        new_no = payload.student_no.strip()
        clean_block = payload.block_code.strip().upper()

        existing = (
            client.table("students")
            .select("id")
            .eq("student_no", orig_no)
            .limit(1)
            .execute()
        )

        if existing.data:
            result = (
                client.table("students")
                .update({
                    "student_no": new_no,
                    "full_name": payload.full_name.strip(),
                    "course": payload.course.strip(),
                    "block_code": clean_block,
                    "room_code": payload.room_code.strip(),
                    "qr_payload": new_no
                })
                .eq("student_no", orig_no)
                .execute()
            )
            if orig_no != new_no:
                client.table("attendance").update({"student_no": new_no}).eq("student_no", orig_no).execute()
        else:
            result = (
                client.table("students")
                .upsert({
                    "student_no": new_no,
                    "full_name": payload.full_name.strip(),
                    "course": payload.course.strip(),
                    "block_code": clean_block,
                    "room_code": payload.room_code.strip(),
                    "qr_payload": new_no
                }, on_conflict="student_no")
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
            att_query = att_query.eq("room_code", payload.room_code.strip())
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
        clean_student_no = payload.student_no.strip()
        clean_room = payload.room_code.strip()
        student_result = (
            client.table("students")
            .select("id")
            .eq("student_no", clean_student_no)
            .limit(1)
            .execute()
        )

        if not student_result.data:
            if not payload.auto_create:
                raise HTTPException(status_code=404, detail="Student ID was not found. Add the student first.")

            clean_block = (payload.block_code or "ICS-01-502P").strip().upper()
            created_student = (
                client.table("students")
                .upsert({
                    "student_no": clean_student_no,
                    "full_name": (payload.full_name or f"Student {clean_student_no}").strip(),
                    "course": (payload.course or "BSIT").strip(),
                    "block_code": clean_block,
                    "room_code": clean_room,
                    "qr_payload": clean_student_no
                }, on_conflict="student_no")
                .execute()
            )
            if not created_student.data:
                raise HTTPException(status_code=400, detail="Failed to auto-register scanned student.")
            student_id = created_student.data[0]["id"]
        else:
            student_id = student_result.data[0]["id"]

        client.table("attendance").upsert({
            "student_id": student_id,
            "student_no": clean_student_no,
            "room_code": clean_room,
            "recorded_date": payload.recorded_date,
            "status": payload.action,
            "time_in": datetime.now().astimezone().isoformat() if payload.action in {"Present", "Late"} else None
        }, on_conflict="student_no,recorded_date").execute()

        return {"ok": True, "message": "Attendance saved."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/assistant.php")
def assistant(prompt: str = Query(default=""), room: str = Query(default="Room 406")):
    clean_prompt = prompt.strip()
    if not clean_prompt:
        return {"ok": False, "reply": "Please enter a question."}
    try:
        client = database()
        students_rows = client.table("students").select("*").execute().data or []
        att_rows = client.table("attendance").select("*").order("id", desc=False).execute().data or []

        name_by_sno = {
            str(s.get("student_no", "")).strip(): s.get("full_name") or str(s.get("student_no", "")).strip()
            for s in students_rows if s.get("student_no")
        }

        room_match = re.search(r"\broom\s+([a-z0-9-]+)\b", clean_prompt, re.IGNORECASE)
        target_room = f"Room {room_match.group(1).upper()}" if room_match else (room.strip() or "Room 406")

        room_att = [
            r for r in att_rows
            if str(r.get("room_code", "")).strip().lower() == target_room.lower()
        ]
        latest_per_student = {}
        for r in room_att:
            sno = str(r.get("student_no", "")).strip()
            if sno:
                latest_per_student[sno] = r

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

        lower = clean_prompt.lower()
        if "absent" in lower:
            if not absent_names:
                return {"ok": True, "reply": f"No absent students recorded in {target_room}."}
            return {"ok": True, "reply": f"Absent in {target_room} ({len(absent_names)}): {', '.join(absent_names)}."}
        if "late" in lower:
            if not late_names:
                return {"ok": True, "reply": f"No late students recorded in {target_room}."}
            return {"ok": True, "reply": f"Late in {target_room} ({len(late_names)}): {', '.join(late_names)}."}
        if "present" in lower or "who" in lower:
            if not present_names:
                return {"ok": True, "reply": f"No present students recorded in {target_room}."}
            return {"ok": True, "reply": f"Present in {target_room} ({len(present_names)}): {', '.join(present_names)}."}

        return {
            "ok": True,
            "reply": (
                f"{target_room} summary — Present ({len(present_names)}): "
                f"{', '.join(present_names) if present_names else 'None'}; "
                f"Late ({len(late_names)}): {', '.join(late_names) if late_names else 'None'}; "
                f"Absent ({len(absent_names)}): {', '.join(absent_names) if absent_names else 'None'}."
            )
        }
    except Exception:
        return {
            "ok": True,
            "reply": "Your request was received. The attendance assistant currently uses the response generated in the browser."
        }


@app.get("/api/students")
def list_students():
    try:
        client = database()
        students_res = client.table("students").select("*").order("full_name").execute()
        attendance_res = client.table("attendance").select("*").order("id", desc=False).execute()
        return {
            "ok": True,
            "students": students_res.data or [],
            "attendance": attendance_res.data or []
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))