from django.contrib import admin
from django.urls import path
from dashboard.views import home, generate_pdf, scan_history ,settings_view # <--- Check this line

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', home, name='home'),
    path('export_pdf/', generate_pdf, name='export_pdf'),
    path('history/', scan_history, name='history'),
    path('history/', scan_history, name='history'),
    path('settings/', settings_view, name='settings'),
]