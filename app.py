from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import os
from pathlib import Path
import random
import re
import smtplib
import secrets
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

# Optional SMTP settings for real OTP email delivery (falls back to Supabase Auth / dev preview if unset)
SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587").strip() or "587")
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASS = os.getenv("SMTP_PASS", "").strip()
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USER or "no-reply@rtu.edu.ph").strip()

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

app = FastAPI(title="RTU School Attendance System API", version="3.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

RTU_EMAIL_REGEX = re.compile(r"^[a-z0-9._-]+@rtu\.edu\.ph$", re.IGNORECASE)
RTU_STUDENT_EMAIL_REGEX = re.compile(r"^(\d{4}-\d{4,10})@rtu\.edu\.ph$", re.IGNORECASE)


def database() -> Client:
    if db_client is None:
        raise HTTPException(
            status_code=500,
            detail="Database access is not configured. Add SUPABASE_SERVICE_ROLE_KEY to your environment variables."
        )
    return db_client


def normalize_prof_email(email: Optional[str]) -> str:
    return (email or "").strip().lower()


def validate_rtu_email(email: str, role: Optional[str] = None) -> str:
    clean = (email or "").strip().lower()
    if not RTU_EMAIL_REGEX.match(clean):
        raise HTTPException(
            status_code=400,
            detail="Only official RTU email accounts (@rtu.edu.ph) are allowed to sign up or sign in (e.g., 2024-113675@rtu.edu.ph)."
        )
    if role == "student":
        # Allow standard RTU student ID format e.g. 2024-113675@rtu.edu.ph or valid RTU student local-part
        local_part = clean.split("@")[0]
        if not re.match(r"^(\d{4}-\d{4,10}|[a-z0-9._-]{3,})$", local_part):
            raise HTTPException(
                status_code=400,
                detail="Please enter a valid RTU Student email (example: 2024-113675@rtu.edu.ph)."
            )
    return clean


def infer_student_no_from_email(email: str) -> str:
    m = RTU_STUDENT_EMAIL_REGEX.match((email or "").strip().lower())
    return m.group(1) if m else ""


def check_rtu_account_active(client: Client, email: str) -> dict:
    """Checks rtu_users / professors tables to verify whether an RTU account is expired or suspended."""
    clean = email.strip().lower()
    now_utc = datetime.now(timezone.utc)
    try:
        res = client.table("rtu_users").select("*").eq("email", clean).limit(1).execute()
        if res.data:
            row = res.data[0]
            status = (row.get("account_status") or "active").lower()
            expires_at = row.get("expires_at")
            if status in {"expired", "suspended"}:
                raise HTTPException(
                    status_code=403,
                    detail="This RTU account is expired or deactivated. Expired RTU accounts cannot sign up or log in."
                )
            if expires_at:
                exp_dt = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < now_utc:
                    client.table("rtu_users").update({"account_status": "expired"}).eq("email", clean).execute()
                    raise HTTPException(
                        status_code=403,
                        detail="Your RTU account has expired. Expired RTU accounts cannot access the system."
                    )
            return row
    except HTTPException:
        raise
    except Exception:
        pass

    try:
        pres = client.table("professors").select("*").eq("email", clean).limit(1).execute()
        if pres.data:
            row = pres.data[0]
            status = (row.get("account_status") or "active").lower()
            expires_at = row.get("expires_at")
            if status in {"expired", "suspended"}:
                raise HTTPException(
                    status_code=403,
                    detail="This RTU faculty account is expired or deactivated."
                )
            if expires_at:
                exp_dt = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < now_utc:
                    client.table("professors").update({"account_status": "expired"}).eq("email", clean).execute()
                    raise HTTPException(
                        status_code=403,
                        detail="Your RTU faculty account has expired."
                    )
            return row
    except HTTPException:
        raise
    except Exception:
        pass

    return {}


def send_otp_email_message(recipient: str, otp_code: str, purpose: str, full_name: str = "") -> bool:
    """Sends a 6-digit OTP verification email via SMTP if configured."""
    if not (SMTP_HOST and SMTP_USER and SMTP_PASS):
        return False
    try:
        action_label = "Sign Up Registration" if purpose == "signup" else "Sign In Verification"
        greeting = f"Hello {full_name}," if full_name else "Hello RTU User,"
        msg = EmailMessage()
        msg["Subject"] = f"[RTU Attendance System] Your {action_label} Code: {otp_code}"
        msg["From"] = SMTP_FROM
        msg["To"] = recipient
        msg.set_content(
            f"{greeting}\n\n"
            f"Your 6-digit verification code for {action_label} in the RTU Centralized Room-Based Attendance System is:\n\n"
            f"    {otp_code}\n\n"
            f"This code will expire in 10 minutes. Do not share this code with anyone.\n\n"
            f"— Rizal Technological University Attendance System"
        )
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        return True
    except Exception:
        return False


def validate_student_digits(student_no: str) -> str:
    clean = student_no.strip()
    digits = re.sub(r"\D", "", clean)
    if not digits or len(digits) > 10:
        raise HTTPException(
            status_code=400,
            detail="Student ID must contain up to 10 numbers (example: 2024-113675)."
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
    password: Optional[str] = ""
    role: Optional[str] = "prof"
    otp_code: Optional[str] = None


class StudentRequest(BaseModel):
    student_no: str
    full_name: str
    course: str = "BSIT"
    block_code: str = "ICS-01-502P"
    student_email: Optional[str] = None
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
    prof_name: Optional[str] = None
    auto_create: bool = True


@app.get("/")
def home():
    html_file = BASE_DIR / "index.html"
    if not html_file.exists():
        raise HTTPException(status_code=404, detail="index.html was not found beside app.py")
    return FileResponse(html_file)


@app.get("/rtu_bg.jpg")
def serve_rtu_bg():
    img_file = BASE_DIR / "rtu_bg.jpg"
    if not img_file.exists():
        raise HTTPException(status_code=404, detail="rtu_bg.jpg not found")
    return FileResponse(img_file, media_type="image/jpeg")


def finalize_user_signup(client: Client, clean_email: str, password: str, resolved_name: str, clean_role: str) -> dict:
    inferred_sno = infer_student_no_from_email(clean_email)
    if inferred_sno:
        clean_role = "student"

    user_id = ""
    user_meta = {
        "full_name": resolved_name,
        "role": clean_role,
        "student_no": inferred_sno
    }

    try:
        created = client.auth.admin.create_user({
            "email": clean_email,
            "password": password,
            "email_confirm": True,
            "user_metadata": user_meta
        })
        if created and created.user:
            user_id = str(created.user.id)
    except Exception as e:
        err_msg = str(e).lower()
        if "already" in err_msg or "registered" in err_msg or "exists" in err_msg:
            # Hanapin ang existing Auth user at i-sync ang password + email_confirm
            try:
                existing_rtu = client.table("rtu_users").select("auth_user_id").eq("email", clean_email).limit(1).execute()
                if existing_rtu.data and existing_rtu.data[0].get("auth_user_id"):
                    user_id = str(existing_rtu.data[0]["auth_user_id"])
                if not user_id:
                    users_page = client.auth.admin.list_users()
                    for u in (users_page or []):
                        if (getattr(u, "email", "") or "").lower() == clean_email:
                            user_id = str(u.id)
                            break
                if user_id:
                    client.auth.admin.update_user_by_id(user_id, {
                        "password": password,
                        "email_confirm": True,
                        "user_metadata": user_meta
                    })
            except Exception as sync_err:
                raise HTTPException(status_code=400, detail=f"Unable to sync existing account: {sync_err}")
        else:
            raise HTTPException(status_code=400, detail=str(e))

    try:
        rtu_row = {
            "full_name": resolved_name,
            "email": clean_email,
            "role": clean_role,
            "is_verified": True,
            "account_status": "active",
            "last_login_at": datetime.now(timezone.utc).isoformat()
        }
        if user_id:
            rtu_row["auth_user_id"] = user_id
        if inferred_sno:
            rtu_row["student_no"] = inferred_sno
        client.table("rtu_users").upsert(rtu_row, on_conflict="email").execute()
    except Exception:
        pass

    if clean_role == "prof":
        try:
            prof_row = {
                "full_name": resolved_name,
                "email": clean_email,
                "role": "prof",
                "is_verified": True,
                "account_status": "active",
                "last_login_at": datetime.now(timezone.utc).isoformat()
            }
            if user_id:
                prof_row["auth_user_id"] = user_id
            client.table("professors").upsert(prof_row, on_conflict="email").execute()
        except Exception:
            pass
    elif clean_role == "student" and inferred_sno:
        try:
            client.table("students").upsert({
                "student_no": inferred_sno,
                "full_name": resolved_name,
                "student_email": clean_email,
                "qr_payload": inferred_sno
            }, on_conflict="student_no").execute()
        except Exception:
            pass

    return {
        "id": user_id or clean_email,
        "email": clean_email,
        "full_name": resolved_name,
        "role": clean_role,
        "student_no": inferred_sno
    }


@app.post("/api/auth.php")
def auth(payload: AuthRequest):
    try:
        mode = payload.mode.lower().strip()
        clean_role = (payload.role or "prof").lower().strip()
        if clean_role not in {"student", "prof"}:
            clean_role = "prof"

        clean_email = validate_rtu_email(str(payload.email), clean_role if mode in {"signup", "request_signup_otp"} else None)
        clean_name = (payload.full_name or "").strip()
        client = database()

        # Check active / non-expired RTU status for every auth operation
        existing_rtu = check_rtu_account_active(client, clean_email)

        # STEP 1A: Request OTP for Sign Up
        if mode == "request_signup_otp":
            if not payload.password or len(payload.password) < 6:
                raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
            resolved_name = clean_name or clean_email.split("@")[0]
            otp_code = f"{random.randint(100000, 999999)}"
            expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

            try:
                client.table("email_otps").update({"used": True}).eq("email", clean_email).eq("purpose", "signup").execute()
                client.table("email_otps").insert({
                    "email": clean_email,
                    "purpose": "signup",
                    "otp_code": otp_code,
                    "payload_json": {
                        "full_name": resolved_name,
                        "password": payload.password,
                        "role": clean_role
                    },
                    "expires_at": expires_at,
                    "used": False
                }).execute()
            except Exception:
                pass

            email_sent = send_otp_email_message(clean_email, otp_code, "signup", resolved_name)
            resp = {
                "ok": True,
                "requires_otp": True,
                "purpose": "signup",
                "email": clean_email,
                "email_sent": email_sent,
                "message": (
                    f"Verification OTP sent to {clean_email}. Please check your RTU inbox."
                    if email_sent
                    else f"Verification code generated for {clean_email}."
                )
            }
            if not email_sent:
                resp["dev_otp"] = otp_code
            return resp

        # STEP 1B: Verify OTP for Sign Up
        if mode == "verify_signup_otp":
            code = (payload.otp_code or "").strip()
            if not code:
                raise HTTPException(status_code=400, detail="Please enter the 6-digit verification code sent to your RTU email.")

            otp_res = (
                client.table("email_otps")
                .select("*")
                .eq("email", clean_email)
                .eq("purpose", "signup")
                .eq("used", False)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if not otp_res.data:
                raise HTTPException(status_code=400, detail="No pending verification code found. Please request a new code.")

            otp_row = otp_res.data[0]
            exp_dt = datetime.fromisoformat(str(otp_row["expires_at"]).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt < datetime.now(timezone.utc):
                raise HTTPException(status_code=400, detail="Verification code has expired. Please request a new code.")
            if str(otp_row.get("otp_code", "")).strip() != code:
                raise HTTPException(status_code=400, detail="Incorrect verification code. Please check your RTU email and try again.")

            client.table("email_otps").update({"used": True}).eq("id", otp_row["id"]).execute()
            saved_payload = otp_row.get("payload_json") or {}
            resolved_name = (saved_payload.get("full_name") or clean_name or clean_email.split("@")[0]).strip()
            resolved_pass = saved_payload.get("password") or payload.password or ""
            resolved_role = saved_payload.get("role") or clean_role

            user_obj = finalize_user_signup(client, clean_email, resolved_pass, resolved_name, resolved_role)
            return {
                "ok": True,
                "message": "Email verified and RTU account created!",
                "user": user_obj
            }

        # STEP 2A: Request OTP for Sign In (validates credentials first, then sends OTP)
        if mode == "request_login_otp":
            if not payload.password:
                raise HTTPException(status_code=400, detail="Password is required.")

            resolved_role = existing_rtu.get("role") or clean_role
            resolved_name = existing_rtu.get("full_name") or clean_name or clean_email.split("@")[0]

            try:
                result = auth_client.auth.sign_in_with_password({
                    "email": clean_email,
                    "password": payload.password
                })
                if result and result.user:
                    meta = result.user.user_metadata or {}
                    resolved_role = meta.get("role") or resolved_role
                    resolved_name = meta.get("full_name") or resolved_name
            except Exception:
                raise HTTPException(status_code=401, detail="Invalid RTU email or password.")

            otp_code = f"{random.randint(100000, 999999)}"
            expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

            try:
                client.table("email_otps").update({"used": True}).eq("email", clean_email).eq("purpose", "login").execute()
                client.table("email_otps").insert({
                    "email": clean_email,
                    "purpose": "login",
                    "otp_code": otp_code,
                    "payload_json": {
                        "full_name": resolved_name,
                        "role": resolved_role
                    },
                    "expires_at": expires_at,
                    "used": False
                }).execute()
            except Exception:
                pass

            email_sent = send_otp_email_message(clean_email, otp_code, "login", resolved_name)
            resp = {
                "ok": True,
                "requires_otp": True,
                "purpose": "login",
                "email": clean_email,
                "email_sent": email_sent,
                "message": (
                    f"Sign-in verification code sent to {clean_email}."
                    if email_sent
                    else f"Sign-in verification code generated for {clean_email}."
                )
            }
            if not email_sent:
                resp["dev_otp"] = otp_code
            return resp

        # STEP 2B: Verify OTP for Sign In
        if mode == "verify_login_otp":
            code = (payload.otp_code or "").strip()
            if not code:
                raise HTTPException(status_code=400, detail="Please enter the 6-digit verification code.")

            otp_res = (
                client.table("email_otps")
                .select("*")
                .eq("email", clean_email)
                .eq("purpose", "login")
                .eq("used", False)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if not otp_res.data:
                raise HTTPException(status_code=400, detail="No pending sign-in verification code found.")

            otp_row = otp_res.data[0]
            exp_dt = datetime.fromisoformat(str(otp_row["expires_at"]).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt < datetime.now(timezone.utc):
                raise HTTPException(status_code=400, detail="Sign-in verification code has expired. Please sign in again.")
            if str(otp_row.get("otp_code", "")).strip() != code:
                raise HTTPException(status_code=400, detail="Incorrect verification code. Please check your RTU email.")

            client.table("email_otps").update({"used": True}).eq("id", otp_row["id"]).execute()
            saved_payload = otp_row.get("payload_json") or {}
            resolved_name = saved_payload.get("full_name") or existing_rtu.get("full_name") or clean_email.split("@")[0]
            resolved_role = saved_payload.get("role") or existing_rtu.get("role") or clean_role
            inferred_sno = existing_rtu.get("student_no") or (infer_student_no_from_email(clean_email) if resolved_role == "student" else "")

            try:
                client.table("rtu_users").update({
                    "last_login_at": datetime.now(timezone.utc).isoformat()
                }).eq("email", clean_email).execute()
                if resolved_role == "prof":
                    client.table("professors").update({
                        "last_login_at": datetime.now(timezone.utc).isoformat()
                    }).eq("email", clean_email).execute()
            except Exception:
                pass

            return {
                "ok": True,
                "user": {
                    "id": clean_email,
                    "email": clean_email,
                    "full_name": resolved_name,
                    "role": resolved_role,
                    "student_no": inferred_sno
                }
            }

        # Legacy direct modes (if ever called directly)
        if mode == "signup":
            resolved_name = clean_name or clean_email.split("@")[0]
            user_obj = finalize_user_signup(client, clean_email, payload.password or "", resolved_name, clean_role)
            return {
                "ok": True,
                "message": "Account created. You can sign in now.",
                "requires_email_confirmation": False,
                "user": user_obj
            }

        if mode == "login":
            result = auth_client.auth.sign_in_with_password({
                "email": clean_email,
                "password": payload.password or ""
            })
            user = result.user
            if not user:
                raise HTTPException(status_code=401, detail="Invalid RTU email or password.")

            meta = user.user_metadata or {}
            resolved_role = meta.get("role") or clean_role
            resolved_name = (
                meta.get("full_name")
                or clean_name
                or (user.email or clean_email).split("@")[0]
            )
            inferred_sno = meta.get("student_no") or (infer_student_no_from_email(clean_email) if resolved_role == "student" else "")

            return {
                "ok": True,
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": resolved_name,
                    "role": resolved_role,
                    "student_no": inferred_sno
                },
                "access_token": result.session.access_token if result.session else None
            }

        raise HTTPException(status_code=400, detail="Unsupported auth mode.")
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
        if payload.student_email:
            row_data["student_email"] = payload.student_email.strip().lower()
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
        prof_name = (payload.prof_name or "").strip()

        if not prof_name and prof_email and prof_email != "guest_prof":
            try:
                p_res = client.table("professors").select("full_name").eq("email", prof_email).limit(1).execute()
                if p_res.data and p_res.data[0].get("full_name"):
                    prof_name = p_res.data[0]["full_name"].strip()
            except Exception:
                pass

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
        if prof_name:
            att_payload["prof_name"] = prof_name

        # Upsert per (student_no, block_code, recorded_date)
        existing_att = (
            client.table("attendance")
            .select("id")
            .eq("student_no", clean_student_no)
            .eq("block_code", clean_block)
            .eq("recorded_date", payload.recorded_date)
            .limit(1)
            .execute()
        )
        if existing_att.data:
            client.table("attendance").update(att_payload).eq("id", existing_att.data[0]["id"]).execute()
        else:
            client.table("attendance").insert(att_payload).execute()

        return {"ok": True, "message": "Attendance saved."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/student_attendance")
def get_student_attendance(
    student_no: str = Query(default=""),
    student_email: str = Query(default="")
):
    """Returns attendance records ONLY for the specified student (for the Student Portal My Attendance tab)."""
    try:
        client = database()
        clean_sno = student_no.strip()
        clean_email = student_email.strip().lower()

        if not clean_sno and clean_email:
            clean_sno = infer_student_no_from_email(clean_email)
            if not clean_sno:
                st_lookup = client.table("students").select("student_no").eq("student_email", clean_email).limit(1).execute()
                if st_lookup.data:
                    clean_sno = str(st_lookup.data[0].get("student_no", "")).strip()

        if not clean_sno:
            return {"ok": True, "student": None, "records": []}

        st_res = client.table("students").select("*").eq("student_no", clean_sno).limit(1).execute()
        student_profile = st_res.data[0] if st_res.data else None

        att_res = (
            client.table("attendance")
            .select("*")
            .eq("student_no", clean_sno)
            .order("id", desc=True)
            .execute()
        )
        raw_records = att_res.data or []

        # Enrich with professor name if available
        prof_emails = list({
            str(r.get("prof_email") or "").strip().lower()
            for r in raw_records
            if str(r.get("prof_email") or "").strip()
        })
        prof_names_map = {}
        if prof_emails:
            try:
                p_res = client.table("professors").select("email,full_name").in_("email", prof_emails).execute()
                for p in (p_res.data or []):
                    prof_names_map[str(p.get("email", "")).lower()] = p.get("full_name") or ""
            except Exception:
                pass

        formatted_records = []
        for r in raw_records:
            p_email = str(r.get("prof_email") or "").strip().lower()
            formatted_records.append({
                "id": r.get("id"),
                "student_no": r.get("student_no"),
                "block_code": (r.get("block_code") or (student_profile.get("block_code") if student_profile else "") or "ICS-01-502P").upper(),
                "recorded_date": r.get("recorded_date") or "",
                "status": r.get("status") or "Absent",
                "time_in": format_time_12h(r.get("time_in")) or "--:--",
                "prof_email": p_email,
                "prof_name": r.get("prof_name") or prof_names_map.get(p_email) or (p_email.split("@")[0].replace(".", " ").title() if p_email else "Class Instructor"),
                "subject_name": r.get("subject_name") or ""
            })

        return {
            "ok": True,
            "student": student_profile,
            "records": formatted_records
        }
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
        return {"ok": False, "reply": "Ask me anything about attendance, blocks, students, or how this system works."}

    try:
        client = database()
        clean_prof = normalize_prof_email(prof_email)
        lower = clean_prompt.lower()
        now_local = manila_now()
        today_label = now_local.strftime("%d %b %y")
        yesterday_label = (now_local - timedelta(days=1)).strftime("%d %b %y")

        # 1. System Overview / About / Features / How it works (for defense questions!)
        if re.search(r"\b(about|system|how does this work|what is this|purpose|features|stack|database|supabase|rtu|otp|authentication|student portal|security)\b", lower) and not re.search(r"\b(present|late|absent|who|summary|rate)\b", lower):
            if re.search(r"\b(otp|email|verification|auth|login|sign ?up|rtu)\b", lower):
                return {
                    "ok": True,
                    "reply": "Only valid, non-expired RTU email accounts (@rtu.edu.ph, such as 2024-113675@rtu.edu.ph) can register or log in. Every Sign Up and Sign In requires a 6-digit Email OTP verification code, and expired RTU accounts are automatically blocked."
                }
            if re.search(r"\b(student|portal|my attendance|role|access)\b", lower):
                return {
                    "ok": True,
                    "reply": "Students have role-isolated access: they can generate/download their personal Student QR Pass and view only their own class attendance records under 'My Attendance', with zero access to professor dashboards, other students' data, or session controls."
                }
            if re.search(r"\b(database|supabase|table|backend|architecture|tech)\b", lower):
                return {
                    "ok": True,
                    "reply": "The system runs on a FastAPI Python backend connected to Supabase PostgreSQL (tables: rtu_users, professors, email_otps, students, and attendance) with Asia/Manila (UTC+8) real-time synchronization."
                }
            return {
                "ok": True,
                "reply": "This is the RTU Centralized Room-Based Attendance System via QR Code Student ID Verification with Natural Language Processing (Quick Query). Professors manage block sessions, scan QR IDs (Present within 15 mins of Start Session, Late after 15 mins), export CSV reports, and query records via QQ, while students access their QR pass and personal attendance records."
            }

       # 2. Help / Commands
        if re.search(r"\b(help|commands|what can you do|how do you work)\b", lower):
            return {
                "ok": True,
                "reply": (
                    "You can ask me direct questions like: "
                    "\"Who's present today?\", \"Who's absent in ICS-01-502P?\", "
                    "\"Is Rouel Dimagiba present?\", \"How many are late?\", "
                    "\"Who arrived first?\", \"Attendance summary today\", or ask about system info."
                )
            }

        # 3. Late policy / grace period rule
        if re.search(r"\b(late policy|grace period|15 min|how is late|session rule)\b", lower):
            return {
                "ok": True,
                "reply": "Students who scan within 15 minutes after Start Session are marked Present; scans after 15 minutes are marked Late. Clicking End Session marks any remaining unscanned students in that block as Absent."
            }

        # 4. Scope Guard
        out_of_scope_match = re.search(
            r"\b(weather|forecast|recipe|cook|movie|song|lyrics|joke|president|news|sports|basketball|nba|math|solve|equation|capital of|history of|physics|chemistry|translate)\b",
            lower
        )
        has_system_term = re.search(
            r"\b(attendance|present|late|absent|block|student|id|qr|scan|check.?in|session|report|calendar|date|time|today|yesterday|rate|percent|summary|qq|quick query|system|rtu|otp|database|supabase)\b",
            lower
        )
        if out_of_scope_match and not has_system_term:
            return {
                "ok": True,
                "reply": "I can only answer questions about attendance records, blocks, student check-ins, class sessions, and how this RTU attendance system works."
            }

        # 5. Date / Time
        if re.search(r"\b(date today|what day|what date)\b", lower):
            return {
                "ok": True,
                "reply": f"Today is {now_local.strftime('%A, %B %d, %Y')} ({today_label})."
            }
        if re.search(r"\b(what time|current time|time now|clock)\b", lower):
            return {
                "ok": True,
                "reply": f"The current time is {now_local.strftime('%I:%M %p').lstrip('0')} (Asia/Manila)."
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

        # 6. Date Scope (Today vs Yesterday vs Explicit Date)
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

        # 7. Block Scope
        ask_all_blocks = bool(re.search(r"\b(all blocks|every block|overall|across blocks)\b", lower))
        block_match = re.search(r"\b([a-z]{2,6}-\d{2}-[a-z0-9]{2,6})\b", clean_prompt, re.IGNORECASE)
        fallback_block = (block or room or "").strip().upper()
        target_block = "" if ask_all_blocks else (block_match.group(1).upper() if block_match else fallback_block)
        in_block_phrase = f" in Block {target_block}" if target_block else ""

        # List blocks query
        if re.search(r"\b(what blocks|which blocks|list blocks|list of blocks|recorded blocks|how many blocks)\b", lower) and not re.search(r"\b(present|late|absent|summary|rate)\b", lower):
            blocks_set = sorted({
                str(r.get("block_code") or "").strip().upper()
                for r in (students_rows + att_rows)
                if str(r.get("block_code") or "").strip()
            })
            if not blocks_set:
                return {"ok": True, "reply": "No blocks are recorded yet."}
            return {"ok": True, "reply": f"You have {len(blocks_set)} recorded block(s): {format_natural_names(blocks_set)}."}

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

        # 8. Specific Student Query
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
                total_p = sum(1 for r in att_rows if str(r.get("student_no", "")).strip() == m["student_no"] and r.get("status") in {"Present", "Late"})
                total_a = sum(1 for r in att_rows if str(r.get("student_no", "")).strip() == m["student_no"] and r.get("status") == "Absent")
                hist_note = f" (Total recorded: {total_p} present/late, {total_a} absent)" if (total_p or total_a) else ""
                return {
                    "ok": True,
                    "reply": f"{m['full_name']} ({m['student_no']}) is {st_word} {when_phrase}{time_clause}{blk_clause}.{hist_note}"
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

        # 9. Earliest / Latest arrival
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

        # 10. Direct Status Answers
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

        # 11. Full Roster
        if re.search(r"\b(list|roster|all students|everyone)\b", lower):
            all_names = [r["full_name"] for r in records]
            return {
                "ok": True,
                "reply": f"There are {total} student(s){in_block_phrase}: {format_natural_names(all_names)}."
            }

        # 12. Summary / Rate / Counts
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
    student_email: Optional[str] = None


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
        if payload.student_email:
            row_data["student_email"] = payload.student_email.strip().lower()
        result = database().table("students").upsert(row_data, on_conflict="student_no").execute()
        return {"ok": True, "student": result.data[0] if result.data else None}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    
@app.post("/api/forgot-password/request")
def forgot_password_request(payload: AuthRequest):

    try:
        clean_email = validate_rtu_email(payload.email)
        client = database()
        existing = client.table("rtu_users").select("auth_user_id,full_name,role").eq("email", clean_email).limit(1).execute()
        if not existing.data:
            raise HTTPException(status_code=404, detail="No registered RTU account found for this email.")

        otp_code = f"{secrets.randbelow(1000000):06d}"
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        client.table("email_otps").insert({
            "email": clean_email,
            "otp_code": otp_code,
            "purpose": "password_reset",
            "expires_at": expires_at,
            "used": False
        }).execute()

        email_sent = False
        return {
            "ok": True,
            "email": clean_email,
            "email_sent": email_sent,
            "backup_otp": otp_code,
            "message": "Verification OTP generated for password reset."
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/forgot-password/reset")
def forgot_password_reset(payload: AuthRequest):
    try:
        clean_email = validate_rtu_email(payload.email)
        code = (payload.otp_code or "").strip()
        new_password = (payload.password or "").strip()
        if len(new_password) < 6:
            raise HTTPException(status_code=400, detail="New password must be at least 6 characters.")

        client = database()
        otp_rows = (
            client.table("email_otps")
            .select("*")
            .eq("email", clean_email)
            .eq("otp_code", code)
            .eq("used", False)
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
        if not otp_rows.data:
            raise HTTPException(status_code=400, detail="Invalid or expired OTP code.")

        otp_row = otp_rows.data[0]
        client.table("email_otps").update({"used": True}).eq("id", otp_row["id"]).execute()

        user_id = ""
        existing = client.table("rtu_users").select("auth_user_id").eq("email", clean_email).limit(1).execute()
        if existing.data and existing.data[0].get("auth_user_id"):
            user_id = str(existing.data[0]["auth_user_id"])
        if not user_id:
            for u in (client.auth.admin.list_users() or []):
                if (getattr(u, "email", "") or "").lower() == clean_email:
                    user_id = str(u.id)
                    break
        if not user_id:
            raise HTTPException(status_code=404, detail="Auth user record not found.")

        client.auth.admin.update_user_by_id(user_id, {
            "password": new_password,
            "email_confirm": True
        })
        return {"ok": True, "message": "Password updated successfully. You can now sign in."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))