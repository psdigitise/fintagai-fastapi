"""
FastAPI SFTP File Transfer Service
Secure file transfer with separate UEN number file via SFTP/SSH
Supports SSH private key authentication in upload-transfer endpoint
"""

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Optional, List
import paramiko
import os
import logging
from datetime import datetime
import tempfile
from pathlib import Path
import json

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="SFTP File Transfer API",
    description="API for transferring files with separate UEN number metadata via SFTP",
    version="1.0.0"
)

# Configuration Model
class SFTPConfig(BaseModel):
    host: str = Field(..., description="SFTP server hostname or IP")
    port: int = Field(22, description="SFTP server port")
    username: str = Field(..., description="SFTP username")
    password: Optional[str] = Field(None, description="SFTP password")
    private_key_path: Optional[str] = Field(None, description="Path to private key file")
    remote_directory: str = Field("/", description="Remote directory path")

# Transfer Request Model
class TransferRequest(BaseModel):
    uen_number: str = Field(..., description="UEN (Unique Entity Number)")
    source_file_path: str = Field(..., description="Local file path to transfer")
    destination_filename: Optional[str] = Field(None, description="Destination filename")
    uen_format: str = Field("json", description="UEN file format: 'json', 'txt', or 'csv'")
    sftp_config: SFTPConfig

# Transfer Response Model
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

# API Endpoints

@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "service": "SFTP File Transfer API",
        "version": "1.0.0",
        "description": "Transfers files with separate UEN metadata file",
        "endpoints": {
            "transfer_file": "/transfer",
            "upload_and_transfer": "/upload-transfer",
            "health": "/health",
            "test_connection": "/test-connection"
        }
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}

@app.post("/transfer", response_model=TransferResponse)
async def transfer_file(request: TransferRequest):
    """
    Transfer a file and separate UEN metadata file to SFTP server
    
    Args:
        request: Transfer request with file path, UEN number, and SFTP config
    
    Returns:
        TransferResponse with transfer details for both files
    """
    sftp_manager = None
    
    try:
        # Initialize SFTP manager
        sftp_manager = SFTPManager(request.sftp_config)
        sftp_manager.connect()
        
        # Determine destination filename
        dest_filename = request.destination_filename or os.path.basename(request.source_file_path)
        
        # Transfer file with UEN metadata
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

@app.post("/upload-transfer", response_model=TransferResponse)
async def upload_and_transfer(
    file: UploadFile = File(...),
    uen_number: str = Form(...),
    sftp_host: str = Form(...),
    sftp_username: str = Form(...),
    sftp_password: Optional[str] = Form(None),
    private_key_path: Optional[str] = Form(None),  # ADDED: SSH private key support
    sftp_port: int = Form(22),
    remote_directory: str = Form("/"),
    uen_format: str = Form("json")
):
    """
    Upload a file and transfer it with separate UEN metadata to SFTP server
    
    Args:
        file: File to upload
        uen_number: UEN (Unique Entity Number)
        sftp_host: SFTP server hostname
        sftp_username: SFTP username
        sftp_password: SFTP password (optional if using private key)
        private_key_path: Path to SSH private key file (optional if using password)
        sftp_port: SFTP port (default: 22)
        remote_directory: Remote directory path (default: /)
        uen_format: UEN file format - json, txt, or csv (default: json)
    
    Returns:
        TransferResponse with transfer details for both files
    """
    sftp_manager = None
    temp_file_path = None
    
    try:
        # Validate authentication method
        if not sftp_password and not private_key_path:
            raise HTTPException(
                status_code=400, 
                detail="Either sftp_password or private_key_path must be provided"
            )
        
        # Save uploaded file temporarily
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as temp_file:
            content = await file.read()
            temp_file.write(content)
            temp_file_path = temp_file.name
        
        # Create SFTP config
        sftp_config = SFTPConfig(
            host=sftp_host,
            port=sftp_port,
            username=sftp_username,
            password=sftp_password,
            private_key_path=private_key_path,  # ADDED: Pass private key path
            remote_directory=remote_directory
        )
        
        # Initialize SFTP manager and transfer
        sftp_manager = SFTPManager(sftp_config)
        sftp_manager.connect()
        
        result = sftp_manager.transfer_file_with_uen(
            local_path=temp_file_path,
            remote_filename=file.filename,
            uen_number=uen_number,
            uen_format=uen_format
        )
        
        return TransferResponse(**result)
        
    except Exception as e:
        logger.error(f"Upload and transfer failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))
        
    finally:
        # Cleanup
        if sftp_manager:
            sftp_manager.disconnect()
        if temp_file_path and os.path.exists(temp_file_path):
            os.unlink(temp_file_path)

@app.post("/test-connection")
async def test_connection(config: SFTPConfig):
    """
    Test SFTP connection with provided credentials
    
    Args:
        config: SFTP configuration
    
    Returns:
        Connection test result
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
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Connection failed: {str(e)}")
        
    finally:
        if sftp_manager:
            sftp_manager.disconnect()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)