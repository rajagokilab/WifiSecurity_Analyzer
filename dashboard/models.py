from django.db import models

class ScanLog(models.Model):
    ssid = models.CharField(max_length=100)
    signal = models.IntegerField()
    security = models.CharField(max_length=50)
    status = models.CharField(max_length=20)
    channel = models.CharField(max_length=10, default="?")
    timestamp = models.DateTimeField(auto_now_add=True) # Automatically saves the time of scan

    def __str__(self):
        return f"{self.ssid} - {self.timestamp}"