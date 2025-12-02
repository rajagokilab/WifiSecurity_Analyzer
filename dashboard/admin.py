from django.contrib import admin
from .models import ScanLog

# This tells Django to show the ScanLog table in the admin panel
@admin.register(ScanLog)
class ScanLogAdmin(admin.ModelAdmin):
    list_display = ('ssid', 'status', 'signal', 'channel', 'timestamp') # Columns to show
    list_filter = ('status', 'timestamp') # Add sidebar filters
    search_fields = ('ssid',) # Add a search bar