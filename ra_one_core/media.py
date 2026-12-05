import contextlib
import csv
import json
import math
import os
import sqlite3
import struct
import wave
from typing import Any, Optional


def _quote_sqlite_ident(name: str) -> str:
    if "\x00" in name:
        raise ValueError("Invalid NUL byte in SQLite identifier")
    return '"' + name.replace('"', '""') + '"'


class MediaEngine:
    """Pillar 8 unified contained inspection engine for text, tables, images, WAV, PDF, SQLite, and GeoJSON/GIS."""

    def __init__(self, workdir: str = ".") -> None:
        self.workdir = os.path.realpath(os.path.abspath(workdir))

    def _resolve_contained(self, target_path: str) -> str:
        raw = (target_path or "").strip()
        if not raw or "\x00" in raw:
            raise PermissionError("Empty or malformed path rejected.")
        joined = raw if os.path.isabs(raw) else os.path.join(self.workdir, raw)
        real_p = os.path.realpath(joined)
        if os.path.commonpath([self.workdir, real_p]) != self.workdir:
            raise PermissionError(f"Path '{target_path}' escapes authorized workdir '{self.workdir}'.")
        if not os.path.isfile(real_p):
            raise FileNotFoundError(f"Media file not found: '{target_path}'")
        return real_p

    def inspect_file(self, path: str, preview_rows: int = 5) -> dict[str, Any]:
        real_p = self._resolve_contained(path)
        ext = os.path.splitext(real_p)[1].lower()
        size_bytes = os.path.getsize(real_p)

        if ext == ".csv":
            return self._inspect_csv(real_p, size_bytes, preview_rows)
        if ext in (".geojson",):
            return self._inspect_geojson(real_p, size_bytes)
        if ext == ".json":
            return self._inspect_json(real_p, size_bytes)
        if ext in (".db", ".sqlite", ".sqlite3"):
            return self._inspect_sqlite(real_p, size_bytes)
        if ext == ".wav":
            return self._inspect_wav(real_p, size_bytes)
        if ext in (".png", ".jpg", ".jpeg", ".gif", ".bmp"):
            return self._inspect_image(real_p, size_bytes, ext)
        if ext == ".pdf":
            return self._inspect_pdf(real_p, size_bytes)
        return self._inspect_text(real_p, size_bytes, ext)

    @staticmethod
    def _inspect_text(real_p: str, size_bytes: int, ext: str) -> dict[str, Any]:
        with open(real_p, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(200_000)
        lines = text.splitlines()
        return {
            "ok": True,
            "kind": "text",
            "ext": ext,
            "size_bytes": size_bytes,
            "line_count": len(lines),
            "preview": "\n".join(lines[:20]),
        }

    @staticmethod
    def _inspect_csv(real_p: str, size_bytes: int, preview_rows: int) -> dict[str, Any]:
        with open(real_p, "r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            rows = list(reader)
        headers = rows[0] if rows else []
        data_rows = rows[1:] if len(rows) > 1 else []
        return {
            "ok": True,
            "kind": "csv_table",
            "size_bytes": size_bytes,
            "columns": headers,
            "column_count": len(headers),
            "row_count": len(data_rows),
            "sample_rows": data_rows[: max(1, preview_rows)],
        }

    @staticmethod
    def _inspect_json(real_p: str, size_bytes: int) -> dict[str, Any]:
        with open(real_p, "r", encoding="utf-8", errors="replace") as fh:
            parsed = json.load(fh)
        if isinstance(parsed, dict) and parsed.get("type") in ("FeatureCollection", "Feature", "Point", "Polygon", "LineString"):
            return MediaEngine._analyze_geojson_obj(parsed, size_bytes)
        return {
            "ok": True,
            "kind": "json",
            "size_bytes": size_bytes,
            "root_type": type(parsed).__name__,
            "keys": list(parsed.keys())[:30] if isinstance(parsed, dict) else None,
            "length": len(parsed) if isinstance(parsed, (dict, list)) else 1,
        }

    @staticmethod
    def _analyze_geojson_obj(parsed: dict[str, Any], size_bytes: int) -> dict[str, Any]:
        coords: list[tuple[float, float]] = []
        geom_types: set[str] = set()

        def _collect_coords(obj: Any) -> None:
            if isinstance(obj, (list, tuple)):
                if len(obj) >= 2 and all(isinstance(v, (int, float)) for v in obj[:2]):
                    coords.append((float(obj[0]), float(obj[1])))
                else:
                    for item in obj:
                        _collect_coords(item)

        def _walk_geom(g: Any) -> None:
            if not isinstance(g, dict):
                return
            gt = g.get("type")
            if gt:
                geom_types.add(str(gt))
            if "coordinates" in g:
                _collect_coords(g["coordinates"])
            for sub in g.get("geometries", []) or []:
                _walk_geom(sub)

        features = parsed.get("features", []) if parsed.get("type") == "FeatureCollection" else ([parsed] if parsed.get("type") == "Feature" else [{"geometry": parsed}])
        for feat in features:
            if isinstance(feat, dict):
                _walk_geom(feat.get("geometry") if "geometry" in feat else feat)

        bbox = None
        if coords:
            lons = [c[0] for c in coords]
            lats = [c[1] for c in coords]
            bbox = [min(lons), min(lats), max(lons), max(lats)]

        return {
            "ok": True,
            "kind": "geojson",
            "size_bytes": size_bytes,
            "geojson_type": parsed.get("type"),
            "feature_count": len(features),
            "geometry_types": sorted(geom_types),
            "bbox": bbox,
        }

    @staticmethod
    def _inspect_geojson(real_p: str, size_bytes: int) -> dict[str, Any]:
        with open(real_p, "r", encoding="utf-8", errors="replace") as fh:
            parsed = json.load(fh)
        if not isinstance(parsed, dict):
            return {"ok": False, "kind": "geojson", "error": "GeoJSON root must be a JSON object."}
        return MediaEngine._analyze_geojson_obj(parsed, size_bytes)

    @staticmethod
    def _inspect_sqlite(real_p: str, size_bytes: int) -> dict[str, Any]:
        conn = sqlite3.connect(f"file:{real_p}?mode=ro", uri=True)
        try:
            tables = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
            ]
            schema: dict[str, Any] = {}
            for tbl in tables[:25]:
                q_tbl = _quote_sqlite_ident(tbl)
                cnt = int(conn.execute(f"SELECT COUNT(*) FROM {q_tbl}").fetchone()[0])  # nosec B608  # noqa: S608
                cols = [r[1] for r in conn.execute(f"PRAGMA table_info({q_tbl})").fetchall()]  # nosec B608  # noqa: S608
                schema[tbl] = {"rows": cnt, "columns": cols}
            return {
                "ok": True,
                "kind": "sqlite",
                "size_bytes": size_bytes,
                "tables": tables,
                "schema": schema,
            }
        finally:
            conn.close()

    @staticmethod
    def _inspect_wav(real_p: str, size_bytes: int) -> dict[str, Any]:
        with wave.open(real_p, "rb") as wf:
            ch = wf.getnchannels()
            sw = wf.getsampwidth()
            fr = wf.getframerate()
            nf = wf.getnframes()
            dur = round(nf / float(fr), 4) if fr > 0 else 0.0
        return {
            "ok": True,
            "kind": "audio_wav",
            "size_bytes": size_bytes,
            "channels": ch,
            "sample_width_bytes": sw,
            "frame_rate_hz": fr,
            "frames": nf,
            "duration_seconds": dur,
        }

    @staticmethod
    def _inspect_image(real_p: str, size_bytes: int, ext: str) -> dict[str, Any]:
        width: Optional[int] = None
        height: Optional[int] = None
        with open(real_p, "rb") as fh:
            header = fh.read(65536)

        if header.startswith(b"\x89PNG\r\n\x1a\n") and len(header) >= 24:
            width, height = struct.unpack(">II", header[16:24])
        elif header.startswith(b"GIF8") and len(header) >= 10:
            width, height = struct.unpack("<HH", header[6:10])
        elif header.startswith(b"BM") and len(header) >= 26:
            width, height = struct.unpack("<ii", header[18:26])
            height = abs(height)
        elif header.startswith(b"\xff\xd8"):
            idx = 2
            while idx + 8 < len(header):
                if header[idx] != 0xFF:
                    idx += 1
                    continue
                marker = header[idx + 1]
                if marker in (0xC0, 0xC1, 0xC2) and idx + 9 < len(header):
                    height, width = struct.unpack(">HH", header[idx + 5 : idx + 9])
                    break
                if idx + 4 >= len(header):
                    break
                seg_len = struct.unpack(">H", header[idx + 2 : idx + 4])[0]
                if seg_len < 2:
                    break
                idx += 2 + seg_len

        ocr_text = None
        ocr_status = "optional_dependency_missing"
        with contextlib.suppress(ImportError, OSError, RuntimeError, ValueError):
            import pytesseract  # type: ignore
            from PIL import Image  # type: ignore

            ocr_text = pytesseract.image_to_string(Image.open(real_p))[:2000]
            ocr_status = "ready"

        return {
            "ok": True,
            "kind": "image",
            "format": ext.lstrip("."),
            "size_bytes": size_bytes,
            "width": width,
            "height": height,
            "ocr_status": ocr_status,
            "ocr_text": ocr_text,
        }

    @staticmethod
    def _inspect_pdf(real_p: str, size_bytes: int) -> dict[str, Any]:
        with open(real_p, "rb") as fh:
            head = fh.read(16)
        is_pdf_header = head.startswith(b"%PDF-")
        try:
            import pypdf  # type: ignore

            reader = pypdf.PdfReader(real_p)
            pages = len(reader.pages)
            sample = "\n".join((reader.pages[i].extract_text() or "") for i in range(min(3, pages)))[:2000]
            return {
                "ok": True,
                "kind": "pdf",
                "size_bytes": size_bytes,
                "pages": pages,
                "status": "ready",
                "preview": sample,
            }
        except Exception:
            return {
                "ok": is_pdf_header,
                "kind": "pdf",
                "size_bytes": size_bytes,
                "valid_pdf_header": is_pdf_header,
                "status": "optional_dependency_missing",
                "note": "Install pypdf for PDF text extraction.",
            }

    @staticmethod
    def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        r_km = 6371.0088
        phi1, phi2 = math.radians(lat1), math.radians(lat2)
        d_phi = math.radians(lat2 - lat1)
        d_lam = math.radians(lon2 - lon1)
        a = math.sin(d_phi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * (math.sin(d_lam / 2.0) ** 2)
        return round(2.0 * r_km * math.atan2(math.sqrt(a), math.sqrt(1.0 - a)), 4)
