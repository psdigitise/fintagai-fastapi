"""
FastAPI SFTP File Transfer Service
Secure file transfer with separate UEN number file via SFTP/SSH
Supports SSH private key authentication in upload-transfer endpoint
"""



from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List
import paramiko
import os
import logging
from datetime import datetime
import tempfile
from pathlib import Path
import json
import pymysql

# ----------------- LOGGING -----------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ----------------- FASTAPI APP -----------------
app = FastAPI(
    title="SFTP File Transfer API",
    description="API for transferring files with separate UEN number metadata via SFTP and tracking in MariaDB",
    version="1.0.0"
)

# CORS (for React frontend)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # for development; later restrict to ["http://localhost:5173"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------- DB HELPER -----------------
def get_db_connection():
    try:
        connection = pymysql.connect(
            host="103.214.132.20",
            user="POC",
            password="admin",
            database="POC",
            port=3306,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True,
        )
        return connection
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database connection failed: {str(e)}")


def init_db():
    """Create tables if not exist: users, file_transfers"""
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # users table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    username VARCHAR(150) NOT NULL UNIQUE,
                    password VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'user',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            # file_transfers table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS file_transfers (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    user_id INT NOT NULL,
                    uen_number VARCHAR(50) NOT NULL,
                    original_filename VARCHAR(255) NOT NULL,
                    remote_path VARCHAR(500) NOT NULL,
                    uen_remote_path VARCHAR(500) NOT NULL,
                    status VARCHAR(50) NOT NULL DEFAULT 'uploaded', 
                    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    admin_reupload_path VARCHAR(500),
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
                """
            )
    finally:
        conn.close()


# Call init_db at import time
init_db()

# ----------------- Pydantic MODELS -----------------

class SFTPConfig(BaseModel):
    host: str = Field(..., description="SFTP server hostname or IP")
    port: int = Field(22, description="SFTP server port")
    username: str = Field(..., description="SFTP username")
    password: Optional[str] = Field(None, description="SFTP password")
    private_key_path: Optional[str] = Field(None, description="Path to private key file")
    remote_directory: str = Field("/", description="Remote directory path")


class TransferRequest(BaseModel):
    uen_number: str = Field(..., description="UEN (Unique Entity Number)")
    source_file_path: str = Field(..., description="Local file path to transfer")
    destination_filename: Optional[str] = Field(None, description="Destination filename")
    uen_format: str = Field("json", description="UEN file format: 'json', 'txt', or 'csv'")
    sftp_config: SFTPConfig


class TransferResponse(BaseModel):
    success: bool
    uen_number: str
    file_transferred: str
    uen_file_transferred: str
    remote_path: str
    uen_remote_path: str
    timestamp: str
    message: str
    file_size: Optional[int] = None


# ---- User Models ----

class UserRegister(BaseModel):
    username: str
    password: str
    role: Optional[str] = "user"  # "user" or "admin"


class UserLogin(BaseModel):
    username: str
    password: str


class UserResponse(BaseModel):
    id: int
    username: str
    role: str


class UpdateStatusRequest(BaseModel):
    status: str  # uploaded, tagged, ready_to_download
    admin_reupload_path: Optional[str] = None


# ----------------- SFTP MANAGER -----------------
class SFTPManager:
    """Manages SFTP connections and file transfers"""

    def __init__(self, config: SFTPConfig):
        self.config = config
        self.client = None
        self.sftp = None

    def connect(self):
        """Establish SFTP connection"""
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            # Connect with password or private key
            if self.config.private_key_path:
                private_key = paramiko.RSAKey.from_private_key_file(
                    self.config.private_key_path
                )
                self.client.connect(
                    hostname=self.config.host,
                    port=self.config.port,
                    username=self.config.username,
                    pkey=private_key,
                    timeout=30
                )
            else:
                self.client.connect(
                    hostname=self.config.host,
                    port=self.config.port,
                    username=self.config.username,
                    password=self.config.password,
                    timeout=30
                )

            self.sftp = self.client.open_sftp()
            logger.info(f"Connected to SFTP server: {self.config.host}")
            return True

        except Exception as e:
            logger.error(f"Failed to connect to SFTP server: {str(e)}")
            raise HTTPException(status_code=500, detail=f"SFTP connection failed: {str(e)}")

    def transfer_file_with_uen(self, local_path: str, remote_filename: str, uen_number: str, uen_format: str = "json") -> dict:
        """Transfer file and separate UEN metadata to remote server"""
        try:
            # Ensure local file exists
            if not os.path.exists(local_path):
                raise FileNotFoundError(f"Local file not found: {local_path}")

            # Get file size
            file_size = os.path.getsize(local_path)

            # Create remote directory if it doesn't exist
            remote_dir = self.config.remote_directory.rstrip('/')
            try:
                self.sftp.chdir(remote_dir)
            except IOError:
                # Directory doesn't exist, create it
                self._create_remote_directory(remote_dir)

            # Use original filename without modification
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

            # Transfer main file
            remote_file_path = f"{remote_dir}/{remote_filename}"
            logger.info(f"Transferring file: {local_path} to {remote_file_path}")
            self.sftp.put(local_path, remote_file_path)

            # Verify file transfer
            remote_stat = self.sftp.stat(remote_file_path)
            if remote_stat.st_size != file_size:
                raise Exception("File size mismatch after transfer")

            logger.info(f"Successfully transferred file: {remote_filename}")

            # Create and transfer UEN metadata file
            uen_file_path, uen_filename = self._create_uen_file(
                remote_filename,
                uen_number,
                timestamp,
                uen_format
            )

            remote_uen_path = f"{remote_dir}/{uen_filename}"
            logger.info(f"Transferring UEN metadata: {uen_file_path} to {remote_uen_path}")
            self.sftp.put(uen_file_path, remote_uen_path)

            # Clean up temporary UEN file
            os.unlink(uen_file_path)

            logger.info(f"Successfully transferred UEN metadata: {uen_filename}")

            return {
                "success": True,
                "uen_number": uen_number,
                "file_transferred": remote_filename,
                "uen_file_transferred": uen_filename,
                "remote_path": remote_file_path,
                "uen_remote_path": remote_uen_path,
                "file_size": file_size,
                "timestamp": datetime.now().isoformat(),
                "message": "File and UEN metadata transferred successfully"
            }

        except Exception as e:
            logger.error(f"File transfer failed: {str(e)}")
            raise HTTPException(status_code=500, detail=f"File transfer failed: {str(e)}")

    def _create_uen_file(self, original_filename: str, uen_number: str, timestamp: str, uen_format: str) -> tuple:
        """Create a temporary UEN metadata file"""
        base_name = os.path.splitext(original_filename)[0]

        if uen_format == "json":
            uen_filename = f"{base_name}_UEN.json"
            uen_data = {
                "uen_number": uen_number,
                "original_filename": original_filename,
                "timestamp": timestamp,
                "transfer_date": datetime.now().isoformat()
            }
            content = json.dumps(uen_data, indent=2)

        elif uen_format == "txt":
            uen_filename = f"{base_name}_UEN.txt"
            content = f"UEN Number: {uen_number}\n"
            content += f"Original Filename: {original_filename}\n"
            content += f"Timestamp: {timestamp}\n"
            content += f"Transfer Date: {datetime.now().isoformat()}\n"

        elif uen_format == "csv":
            uen_filename = f"{base_name}_UEN.csv"
            content = "Field,Value\n"
            content += f"UEN Number,{uen_number}\n"
            content += f"Original Filename,{original_filename}\n"
            content += f"Timestamp,{timestamp}\n"
            content += f"Transfer Date,{datetime.now().isoformat()}\n"
        else:
            raise ValueError(f"Unsupported UEN format: {uen_format}")

        # Create temporary file
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix=f'.{uen_format}') as temp_file:
            temp_file.write(content)
            temp_path = temp_file.name

        return temp_path, uen_filename

    def _create_remote_directory(self, path: str):
        """Create remote directory recursively"""
        dirs = path.split('/')
        current_dir = ''
        for dir_name in dirs:
            if not dir_name:
                continue
            current_dir = f"{current_dir}/{dir_name}"
            try:
                self.sftp.chdir(current_dir)
            except IOError:
                self.sftp.mkdir(current_dir)
                self.sftp.chdir(current_dir)

    def disconnect(self):
        """Close SFTP connection"""
        try:
            if self.sftp:
                self.sftp.close()
            if self.client:
                self.client.close()
            logger.info("SFTP connection closed")
        except Exception as e:
            logger.error(f"Error closing connection: {str(e)}")


# ----------------- BASIC ENDPOINTS -----------------

@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "service": "SFTP File Transfer API",
        "version": "1.0.0",
        "description": "Transfers files with separate UEN metadata file and tracks in MariaDB",
        "endpoints": {
            "transfer_file": "/transfer",
            "upload_and_transfer": "/upload-transfer",
            "health": "/health",
            "test_connection": "/test-connection",
            "db_test": "/db-test",
            "register": "/register",
            "login": "/login",
            "user_files": "/files/me/{user_id}",
            "admin_files": "/files/admin",
            "update_status": "/files/{file_id}/status"
        }
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}


@app.get("/db-test")
async def test_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT DATABASE() AS db;")
    db_name = cursor.fetchone()
    conn.close()
    return {
        "success": True,
        "message": "Connected to MariaDB successfully!",
        "database": db_name
    }


# ----------------- AUTH ENDPOINTS -----------------

@app.post("/register", response_model=UserResponse)
async def register_user(user: UserRegister):
    """
    Simple registration.
    - username must be unique
    - password stored as plain text (for now, as you asked SIMPLE)
    - role: 'user' or 'admin' (admin you can insert manually or via this API)
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT id FROM users WHERE username=%s", (user.username,))
            existing = cursor.fetchone()
            if existing:
                raise HTTPException(status_code=400, detail="Username already exists")

            cursor.execute(
                "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
                (user.username, user.password, user.role or "user"),
            )
            user_id = cursor.lastrowid

        return UserResponse(id=user_id, username=user.username, role=user.role or "user")
    finally:
        conn.close()


@app.post("/login")
async def login(credentials: UserLogin):
    """
    Simple login:
    - checks username + password
    - returns user_id, username, role
    Frontend can store user_id in localStorage.
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, username, role FROM users WHERE username=%s AND password=%s",
                (credentials.username, credentials.password),
            )
            user = cursor.fetchone()
            if not user:
                raise HTTPException(status_code=401, detail="Invalid username or password")

        return {
            "success": True,
            "user_id": user["id"],
            "username": user["username"],
            "role": user["role"],
        }
    finally:
        conn.close()


# ----------------- SFTP TRANSFER ENDPOINTS -----------------

@app.post("/transfer", response_model=TransferResponse)
async def transfer_file(request: TransferRequest):
    """
    Transfer a file from LOCAL disk (where FastAPI runs) to SFTP + UEN metadata.
    Used mainly for server-side transfers.
    """
    sftp_manager = None

    try:
        sftp_manager = SFTPManager(request.sftp_config)
        sftp_manager.connect()

        dest_filename = request.destination_filename or os.path.basename(request.source_file_path)

        result = sftp_manager.transfer_file_with_uen(
            local_path=request.source_file_path,
            remote_filename=dest_filename,
            uen_number=request.uen_number,
            uen_format=request.uen_format
        )

        return TransferResponse(**result)

    except Exception as e:
        logger.error(f"Transfer failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

    finally:
        if sftp_manager:
            sftp_manager.disconnect()


# @app.post("/upload-transfer", response_model=TransferResponse)
# async def upload_and_transfer(
#     file: UploadFile = File(...),
#     uen_number: str = Form(...),
#     user_id: int = Form(...),  # ✅ who uploaded (person 1 or 2)
#     sftp_host: str = Form(...),
#     sftp_username: str = Form(...),
#     sftp_password: Optional[str] = Form(None),
#     private_key_path: Optional[str] = Form(None),
#     sftp_port: int = Form(22),
#     remote_directory: str = Form("/"),
#     uen_format: str = Form("json"),
# ):
#     """
#     Upload a file from frontend → FastAPI → SFTP + UEN JSON.
#     Also records the file in MariaDB with status = 'uploaded'.
#     """
#     sftp_manager = None
#     temp_file_path = None

#     try:
#         # Validate authentication method
#         if not sftp_password and not private_key_path:
#             raise HTTPException(
#                 status_code=400,
#                 detail="Either sftp_password or private_key_path must be provided",
#             )

#         # Save uploaded file temporarily
#         with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as temp_file:
#             content = await file.read()
#             temp_file.write(content)
#             temp_file_path = temp_file.name

#         # Create SFTP config
#         sftp_config = SFTPConfig(
#             host=sftp_host,
#             port=sftp_port,
#             username=sftp_username,
#             password=sftp_password,
#             private_key_path=private_key_path,
#             remote_directory=remote_directory,
#         )

#         # Initialize SFTP manager and transfer
#         sftp_manager = SFTPManager(sftp_config)
#         sftp_manager.connect()

#         result = sftp_manager.transfer_file_with_uen(
#             local_path=temp_file_path,
#             remote_filename=file.filename,
#             uen_number=uen_number,
#             uen_format=uen_format,
#         )

#         # ✅ Store in DB with status = 'uploaded'
#         conn = get_db_connection()
#         try:
#             with conn.cursor() as cursor:
#                 cursor.execute(
#                     """
#                     INSERT INTO file_transfers 
#                     (user_id, uen_number, original_filename, remote_path, uen_remote_path, status)
#                     VALUES (%s, %s, %s, %s, %s, %s)
#                     """,
#                     (
#                         user_id,
#                         uen_number,
#                         result["file_transferred"],
#                         result["remote_path"],
#                         result["uen_remote_path"],
#                         "document_uploaded",
#                     ),
#                 )
#         finally:
#             conn.close()

#         return TransferResponse(**result)

#     except Exception as e:
#         logger.error(f"Upload and transfer failed: {str(e)}")
#         raise HTTPException(status_code=500, detail=str(e))

#     finally:
#         if sftp_manager:
#             sftp_manager.disconnect()
#         if temp_file_path and os.path.exists(temp_file_path):
#             os.unlink(temp_file_path)


@app.post("/upload-transfer", response_model=TransferResponse)
async def upload_and_transfer(
    file: UploadFile = File(...),
    uen_number: str = Form(...),
    user_id: int = Form(...),
    sftp_host: str = Form(...),
    sftp_username: str = Form(...),
    sftp_password: Optional[str] = Form(None),
    private_key_path: Optional[str] = Form(None),
    sftp_port: int = Form(22),
    remote_directory: str = Form("/fintagsai/fintags_user/IN"),
    uen_format: str = Form("json"),
):
    """
    User uploads file → store under IN/<UEN_NUMBER>/ folder → save DB
    """
    sftp_manager = None
    temp_file_path = None

    try:
        if not sftp_password and not private_key_path:
            raise HTTPException(
                status_code=400,
                detail="Either sftp_password or private_key_path must be provided",
            )

        # Save file to temp
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as temp_file:
            content = await file.read()
            temp_file.write(content)
            temp_file_path = temp_file.name

        # Build UEN folder under IN
        uen_directory = f"{remote_directory.rstrip('/')}/{uen_number}"

        # Updated SFTP config
        sftp_config = SFTPConfig(
            host=sftp_host,
            port=sftp_port,
            username=sftp_username,
            password=sftp_password,
            private_key_path=private_key_path,
            remote_directory=uen_directory,  # store inside UEN folder
        )

        # Transfer to SFTP
        sftp_manager = SFTPManager(sftp_config)
        sftp_manager.connect()

        result = sftp_manager.transfer_file_with_uen(
            local_path=temp_file_path,
            remote_filename=file.filename,
            uen_number=uen_number,
            uen_format=uen_format,
        )

        # Save in DB
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO file_transfers 
                (user_id, uen_number, original_filename, remote_path, uen_remote_path, status)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    user_id,
                    uen_number,
                    result["file_transferred"],
                    result["remote_path"],
                    result["uen_remote_path"],
                    "document_uploaded",
                ),
            )

        return TransferResponse(**result)

    except Exception as e:
        raise HTTPException(500, f"Upload failed: {str(e)}")

    finally:
        if sftp_manager:
            sftp_manager.disconnect()
        if temp_file_path and os.path.exists(temp_file_path):
            os.unlink(temp_file_path)


@app.post("/test-connection")
async def test_connection(config: SFTPConfig):
    """
    Test SFTP connection with provided credentials
    """
    sftp_manager = None

    try:
        sftp_manager = SFTPManager(config)
        sftp_manager.connect()

        return {
            "success": True,
            "message": "Connection successful",
            "host": config.host,
            "port": config.port,
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Connection failed: {str(e)}")

    finally:
        if sftp_manager:
            sftp_manager.disconnect()


# ----------------- FILE STATUS + LIST APIs -----------------

@app.get("/files/me/{user_id}")
async def list_user_files(user_id: int):
    """
    List all files uploaded by this user (person 1 or 2),
    with their statuses:
    - uploaded
    - tagged
    - ready_to_download
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, user_id, uen_number, original_filename,
                       remote_path, uen_remote_path, status,
                       uploaded_at, updated_at, admin_reupload_path
                FROM file_transfers
                WHERE user_id = %s
                ORDER BY uploaded_at DESC
                """,
                (user_id,),
            )
            rows = cursor.fetchall()

        return {"success": True, "files": rows}
    finally:
        conn.close()


@app.get("/files/admin")
async def list_all_files():
    """
    Admin view: see all files from all users.
    (You can secure this later using role check or admin token)
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT ft.*, u.username
                FROM file_transfers ft
                JOIN users u ON ft.user_id = u.id
                ORDER BY ft.uploaded_at DESC
                """
            )
            rows = cursor.fetchall()

        return {"success": True, "files": rows}
    finally:
        conn.close()


#from fastapi.responses import FileResponse

@app.get("/download")
async def download_sftp_file(
    remote_path: str,
    sftp_host: str,
    sftp_username: str,
    private_key_path: str,
    sftp_port: int = 22
):
    """
    Download a file from AWS SFTP and return it to the browser.
    """

    # Connect to SFTP
    try:
        key = paramiko.RSAKey.from_private_key_file(private_key_path)

        transport = paramiko.Transport((sftp_host, sftp_port))
        transport.connect(username=sftp_username, pkey=key)

        sftp = paramiko.SFTPClient.from_transport(transport)

        # Create temp local file
        temp_path = f"/tmp/{os.path.basename(remote_path)}"

        # Download from SFTP
        sftp.get(remote_path, temp_path)

        sftp.close()
        transport.close()

        return FileResponse(
            temp_path,
            filename=os.path.basename(remote_path),
            media_type="application/octet-stream",
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Download failed: {str(e)}")



@app.post("/files/{file_id}/status")
async def update_file_status(file_id: int, data: UpdateStatusRequest):
    """
    Admin updates file status:
    - status: uploaded | tagged | ready_to_download
    - optional admin_reupload_path: SFTP path of admin re-uploaded file
    """
    # allowed_status = ["uploaded", "tagged", "ready_to_download","parsing","validated"]
    allowed_status = [
    "document_uploaded",
    "data_extraction",
    "xbrl_mapping",
    "validation_review",
    "xbrl_ready"
    ]

    if data.status not in allowed_status:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Allowed: {allowed_status}",
        )

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT id FROM file_transfers WHERE id=%s", (file_id,))
            existing = cursor.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="File record not found")

            cursor.execute(
                """
                UPDATE file_transfers
                SET status=%s, admin_reupload_path=%s
                WHERE id=%s
                """,
                (
                    data.status,
                    data.admin_reupload_path,
                    file_id,
                ),
            )

        return {"success": True, "message": "Status updated"}
    finally:
        conn.close()

# @app.post("/upload-output")
# async def upload_output_file(
#     file: UploadFile = File(...),
#     file_id: int = Form(...),
#     user_id: int = Form(...),
#     sftp_host: str = Form(...),
#     sftp_username: str = Form(...),
#     private_key_path: str = Form(...),
#     remote_directory: str = Form("/fintagsai/fintags_user/OUT"),
#     sftp_port: int = Form(22)
# ):
#     """
#     Admin uploads processed file to OUT directory.
#     This marks the file as ready_to_download for the user.
#     """

#     temp_file_path = None

#     try:
#         # Save locally first
#         with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as temp_file:
#             temp_file.write(await file.read())
#             temp_file_path = temp_file.name

#         # Connect to SFTP
#         key = paramiko.RSAKey.from_private_key_file(private_key_path)
#         transport = paramiko.Transport((sftp_host, sftp_port))
#         transport.connect(username=sftp_username, pkey=key)

#         sftp = paramiko.SFTPClient.from_transport(transport)

#         # Upload the file to OUT folder
#         remote_path = f"{remote_directory}/{file.filename}"
#         sftp.put(temp_file_path, remote_path)

#         sftp.close()
#         transport.close()

#         # Update DB
#         conn = get_db_connection()
#         with conn.cursor() as cursor:
#             cursor.execute("""
#                 UPDATE file_transfers
#                 SET status='ready_to_download',
#                     admin_reupload_path=%s
#                 WHERE id=%s AND user_id=%s
#             """, (remote_path, file_id, user_id))

#         return {
#             "success": True,
#             "message": "Output uploaded successfully. User can now download.",
#             "file_id": file_id,
#             "output_path": remote_path
#         }

#     except Exception as e:
#         raise HTTPException(500, f"Output upload failed: {str(e)}")

#     finally:
#         if temp_file_path and os.path.exists(temp_file_path):
#             os.unlink(temp_file_path)


@app.post("/upload-output")
async def upload_output_file(
    file: UploadFile = File(...),
    file_id: int = Form(...),
    user_id: int = Form(...),
    sftp_host: str = Form(...),
    sftp_username: str = Form(...),
    private_key_path: str = Form(...),
    remote_directory: str = Form("/fintagsai/fintags_user/OUT"),
    sftp_port: int = Form(22)
):
    """
    Admin uploads processed file → OUT/<UEN>/ folder → marks ready_to_download
    """
    temp_file_path = None

    try:
        # Save file temporarily
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as temp_file:
            temp_file.write(await file.read())
            temp_file_path = temp_file.name

        # Fetch UEN Number from DB
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute("SELECT uen_number FROM file_transfers WHERE id=%s", (file_id,))
            row = cursor.fetchone()

        if not row:
            raise HTTPException(404, "File record not found")

        uen_number = row["uen_number"]

        # Build OUT/<UEN> directory
        uen_directory = f"{remote_directory.rstrip('/')}/{uen_number}"

        # Connect to SFTP
        key = paramiko.RSAKey.from_private_key_file(private_key_path)
        transport = paramiko.Transport((sftp_host, sftp_port))
        transport.connect(username=sftp_username, pkey=key)
        sftp = paramiko.SFTPClient.from_transport(transport)

        # Ensure folder exists
        try:
            sftp.chdir(uen_directory)
        except IOError:
            parts = uen_directory.split('/')
            current = ""
            for part in parts:
                if part == "":
                    continue
                current += f"/{part}"
                try:
                    sftp.chdir(current)
                except IOError:
                    sftp.mkdir(current)
                    sftp.chdir(current)

        # Upload file
        remote_path = f"{uen_directory}/{file.filename}"
        sftp.put(temp_file_path, remote_path)

        sftp.close()
        transport.close()

        # Update DB
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE file_transfers
                SET status='xbrl_ready',
                    admin_reupload_path=%s
                WHERE id=%s AND user_id=%s
            """, (remote_path, file_id, user_id))

        return {
            "success": True,
            "file_id": file_id,
            "output_path": remote_path,
            "message": "Output uploaded and ready for user download."
        }

    except Exception as e:
        raise HTTPException(500, f"Output upload failed: {str(e)}")

    finally:
        if temp_file_path and os.path.exists(temp_file_path):
            os.unlink(temp_file_path)


import mimetypes
from fastapi.responses import FileResponse

@app.get("/download-output")
async def download_output_file(
    file_id: int,
    user_id: int,
    sftp_host: str,
    sftp_username: str,
    private_key_path: str,
    sftp_port: int = 22
):
    """
    User downloads final processed file from OUT folder.
    Must keep original file format (PDF, CSV, ZIP, PNG, etc.)
    """

    # Validate DB record
    conn = get_db_connection()
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT admin_reupload_path, status 
            FROM file_transfers 
            WHERE id=%s AND user_id=%s
        """, (file_id, user_id))

        file_row = cursor.fetchone()

    if not file_row:
        raise HTTPException(404, "File not found or does not belong to this user")

    if file_row["status"] != "xbrl_ready":
        raise HTTPException(403, "File is not ready to download")

    remote_path = file_row["admin_reupload_path"]

    # Download from SFTP
    try:
        key = paramiko.RSAKey.from_private_key_file(private_key_path)
        transport = paramiko.Transport((sftp_host, sftp_port))
        transport.connect(username=sftp_username, pkey=key)
        sftp = paramiko.SFTPClient.from_transport(transport)

        filename = os.path.basename(remote_path)
        temp_path = f"/tmp/{filename}"

        sftp.get(remote_path, temp_path)

        sftp.close()
        transport.close()

        # Detect MIME type from filename
        mime_type, _ = mimetypes.guess_type(filename)
        if not mime_type:
            mime_type = "application/octet-stream"

        # Return correct file format
        return FileResponse(
            temp_path,
            filename=filename,
            media_type=mime_type
        )

    except Exception as e:
        raise HTTPException(500, f"Download failed: {str(e)}")


    
@app.get("/download-input")
async def download_input_file(
    file_id: int,
    sftp_host: str,
    sftp_username: str,
    private_key_path: str,
    sftp_port: int = 22
):
    """
    Admin downloads the original file uploaded by the user (IN folder).
    This reads 'remote_path' from DB.
    """
    conn = get_db_connection()
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT remote_path 
            FROM file_transfers
            WHERE id=%s
        """, (file_id,))

        row = cursor.fetchone()

        if not row:
            raise HTTPException(404, "File not found")

        remote_path = row["remote_path"]   # 🔥 original uploaded file path

    # Download from SFTP
    try:
        key = paramiko.RSAKey.from_private_key_file(private_key_path)
        transport = paramiko.Transport((sftp_host, sftp_port))
        transport.connect(username=sftp_username, pkey=key)

        sftp = paramiko.SFTPClient.from_transport(transport)

        filename = os.path.basename(remote_path)
        temp_path = f"/tmp/{filename}"

        sftp.get(remote_path, temp_path)

        sftp.close()
        transport.close()

        # Detect MIME
        mime_type, _ = mimetypes.guess_type(filename)
        if not mime_type:
            mime_type = "application/octet-stream"

        return FileResponse(
            temp_path,
            filename=filename,
            media_type=mime_type
        )

    except Exception as e:
        raise HTTPException(500, f"Download failed: {str(e)}")



# ----------------- MAIN -----------------
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)




# in the file uploade IN or OUT it want to create a folder name based on the UEN Number it want to go and store if the UEN Number alreay exist store in the same folder 