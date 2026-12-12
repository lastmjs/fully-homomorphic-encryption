import io, sys
from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen import canvas

src, dst = sys.argv[1], sys.argv[2]
reader, writer = PdfReader(src), PdfWriter()
for i, page in enumerate(reader.pages):
    w, h = float(page.mediabox.width), float(page.mediabox.height)
    if i > 0:
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=(w, h))
        c.setFont("Helvetica", 9)
        c.setFillGray(0.45)
        c.drawCentredString(w / 2, 30, str(i + 1))
        c.save()
        buf.seek(0)
        page.merge_page(PdfReader(buf).pages[0])
    writer.add_page(page)
writer.write(dst)
