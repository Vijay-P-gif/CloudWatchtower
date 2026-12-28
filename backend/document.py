"""Text-only PDF output. No external image decoding or remote assets."""

import io, textwrap
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject as N, DecodedStreamObject


def document(rows, title):
    pdf = PdfWriter()
    font = DictionaryObject(
        {
            N("/Type"): N("/Font"),
            N("/Subtype"): N("/Type1"),
            N("/BaseFont"): N("/Courier"),
        }
    )
    lines = [
        line
        for row in rows
        for line in textwrap.wrap(" / ".join(map(str, row)), 86) + [""]
    ]
    for start in range(0, len(lines), 44):
        page = pdf.add_blank_page(width=595, height=842)
        page[N("/Resources")] = DictionaryObject(
            {N("/Font"): DictionaryObject({N("/F"): font})}
        )
        stream = DecodedStreamObject()

        def draw(x, y, size, label):
            value = label.encode("ascii", "replace").hex()
            return f"BT /F {size} Tf {x} {y} Td <{value}> Tj ET\n"

        commands = "0.07 0.16 0.3 rg 0 775 595 67 re f 1 1 1 rg\n" + draw(
            34, 801, 15, title
        )
        commands += "0.1 0.2 0.3 rg\n" + draw(
            34, 32, 9, f"Confidential    /    {start // 44 + 1}"
        )
        for i, line in enumerate(lines[start : start + 44]):
            commands += draw(34, 748 - 15 * i, 10, line)
        stream.set_data(commands.encode())
        page.replace_contents(stream)
    buf = io.BytesIO()
    pdf.write(buf)
    return buf.getvalue()
