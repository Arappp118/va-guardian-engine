"""
Shared ASCII Branding & Forensic Watermark definitions for VA-GUARDIAN Engine.
Pure 7-bit ASCII for guaranteed column-perfect monospace rendering in DOCX, PDF, Web, and Terminal.
"""

ASCII_BANNER = r"""
+==============================================================================+
|  __     ___       ____ _   _   _    ____  ____ ___    _    _   _             |
|  \ \   / / \     / ___| | | | / \  |  _ \|  _ \_ _|  / \  | \ | |            |
|   \ \ / / _ \   | |  _| | | |/ _ \ | |_) | | | | |  / _ \ |  \| |            |
|    \ V / ___ \  | |_| | |_| / ___ \|  _ <| |_| | | / ___ \| |\  |            |
|     \_/_/   \_\  \____|\___/_/   \_\_| \_\____/___/_/   \_\_| \_|            |
|                                                                              |
|  FORENSIC VA REPORT ENGINE v1.0  //  AUTOMATED SECURITY AUDIT (DOCX & PDF)   |
+==============================================================================+
""".strip("\n")

ASCII_WATERMARK_SEAL = (
    "+===================================================================================+\n"
    "|  [ VA-GUARDIAN // FORENSIC VA REPORT ENGINE ]           STATUS: VERIFIED AUDIT    |\n"
    "|  __     ___       ____ _   _   _    ____  ____ ___    _    _   _   OWASP / PTES   |\n"
    "|  \\ \\   / / \\     / ___| | | | / \\  |  _ \\|  _ \\_ _|  / \\  | \\ | |  TOP SECRET     |\n"
    "|   \\ \\ / / _ \\   | |  _| | | |/ _ \\ | |_) | | | | |  / _ \\ |  \\| |  DOCX & PDF     |\n"
    "|    \\_/_/   \\_\\  \\____|\\___/_/   \\_\\|_| \\_\\____/___/_/   \\_\\|_| \\_|  ENGINE v1.0   |\n"
    "+===================================================================================+"
)

PDF_DIAGONAL_WATERMARK = "SANGAT RAHASIA // VA-GUARDIAN"
DOCX_PAGE_HEADER_TEXT = "KLASIFIKASI: SANGAT RAHASIA / RESTRICTED  |  VA-GUARDIAN FORENSIC VA ENGINE"
DOCX_PAGE_FOOTER_TEXT = "DOKUMEN AUDIT KEAMANAN RESMI — DILARANG MENYEBARLUASKAN TANPA IZIN TERTULIS"
