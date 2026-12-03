from .admin import router as admin_router
from .auth import router as auth_router
from .internal import router as internal_router
from .payments import router as payments_router
from .rides_stub import router as rides_router
from .student_id import router as student_id_router

ROUTERS = [auth_router, student_id_router, payments_router, rides_router, admin_router, internal_router]
