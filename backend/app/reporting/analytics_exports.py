import csv
import json
import io
from typing import List, Dict, Any

class AnalyticsExports:
    """Exports raw analytical logs, incidents databases, and forensic timelines to CSV / JSON files."""

    @staticmethod
    def export_timeline_to_csv(timeline: List[Dict[str, Any]]) -> str:
        """Converts chronologically aggregated host timelines into standard CSV file payload."""
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write CSV headers
        writer.writerow(["Timestamp", "Category", "Event Type", "Title", "Description", "Severity"])
        
        for event in timeline:
            writer.writerow([
                event.get("timestamp", ""),
                event.get("category", ""),
                event.get("event_type", ""),
                event.get("title", ""),
                event.get("description", ""),
                event.get("severity", "")
            ])
            
        return output.getvalue()

    @staticmethod
    def export_timeline_to_json(timeline: List[Dict[str, Any]]) -> str:
        """Serializes host timelines to pretty printed JSON structure."""
        return json.dumps(timeline, indent=2)

    @staticmethod
    def export_incidents_to_csv(incidents: List[Dict[str, Any]]) -> str:
        """Converts security incidents catalogs to standard CSV file payload."""
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write CSV headers
        writer.writerow(["Incident ID", "Source IP", "Severity", "Status", "Created At", "Updated At", "Description", "Analyst Comments Count"])
        
        for inc in incidents:
            notes_count = len(inc.get("analyst_notes", []))
            writer.writerow([
                inc.get("id", ""),
                inc.get("source_ip", ""),
                inc.get("severity", ""),
                inc.get("status", ""),
                inc.get("created_at", ""),
                inc.get("updated_at", ""),
                inc.get("description", ""),
                notes_count
            ])
            
        return output.getvalue()
