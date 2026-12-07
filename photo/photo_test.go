package photo

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

// withExif puts an APP1 with IFD0's Orientation and a GPS IFD (Paris) right after a JPEG's SOI, as a phone camera does.
func withExif(t *testing.T, img image.Image, orientation uint16) []byte {
	t.Helper()
	var j bytes.Buffer
	if err := jpeg.Encode(&j, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	tiff := []byte("II*\x00")
	tiff = le.AppendUint32(tiff, 8)
	// IFD0: Orientation, GPSInfo pointer.
	tiff = le.AppendUint16(tiff, 2)
	tiff = append(le.AppendUint16(le.AppendUint16(tiff, 0x0112), 3), 1, 0, 0, 0)
	tiff = append(le.AppendUint16(tiff, orientation), 0, 0)
	gps := uint32(8 + 2 + 2*12 + 4)
	tiff = le.AppendUint32(le.AppendUint32(le.AppendUint16(le.AppendUint16(tiff, 0x8825), 4), 1), gps)
	tiff = le.AppendUint32(tiff, 0)
	// GPS IFD: GPSLatitudeRef "N" and a marker string a test can look for.
	tiff = le.AppendUint16(tiff, 1)
	tiff = append(le.AppendUint32(le.AppendUint16(le.AppendUint16(tiff, 0x0001), 2), 2), 'N', 0, 0, 0)
	tiff = le.AppendUint32(tiff, 0)
	tiff = append(tiff, []byte("GPS-48.8566N-2.3522E")...)
	seg := append([]byte("Exif\x00\x00"), tiff...)
	app1 := append([]byte{0xFF, 0xE1}, byte((len(seg)+2)>>8), byte(len(seg)+2))
	app1 = append(app1, seg...)
	b := j.Bytes()
	return append(append(append([]byte{}, b[:2]...), app1...), b[2:]...)
}

// marked: a picture wider than tall, red on its left edge, so a turn shows where the red went.
func marked(w, h int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{40, 120, 200, 255}
			if x < w/8 {
				c = color.RGBA{230, 20, 20, 255}
			}
			img.Set(x, y, c)
		}
	}
	return img
}

func decode(t *testing.T, b []byte) image.Image {
	t.Helper()
	img, f, err := image.Decode(bytes.NewReader(b))
	if err != nil || f != "jpeg" {
		t.Fatalf("not a JPEG: %v %s", err, f)
	}
	return img
}

func reddish(c color.Color) bool {
	r, g, b, _ := c.RGBA()
	return r > 0xA000 && g < 0x6000 && b < 0x6000
}

func TestACameraPhotoLeavesWithoutExifOrGPSAndTurnedUpright(t *testing.T) {
	src := withExif(t, marked(3000, 1500), 6) // 6: the camera was turned; show it 90° clockwise
	if jpegOrientation(src) != 6 || !bytes.Contains(src, []byte("GPS-48.8566N")) {
		t.Fatal("the test picture lacks its EXIF")
	}
	m, err := Make(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{m.Photo, m.Preview} {
		if bytes.Contains(out, []byte("Exif")) || bytes.Contains(out, []byte("GPS-48.8566N")) || bytes.Contains(out, []byte{0xFF, 0xE1}) {
			t.Fatal("EXIF or GPS left in what goes out")
		}
	}
	img := decode(t, m.Photo)
	if b := img.Bounds(); b.Dx() != 1024 || b.Dy() != 2048 || m.Width != 1024 || m.Height != 2048 {
		t.Fatalf("not upright and fitted: %v", b)
	}
	// Clockwise: the left edge's red is now along the top.
	if !reddish(img.At(512, 20)) || reddish(img.At(512, 2000)) {
		t.Fatal("the red edge isn't at the top: not turned clockwise")
	}
	p := decode(t, m.Preview)
	if b := p.Bounds(); max(b.Dx(), b.Dy()) != PreviewSide || len(m.Preview) > MaxPreview {
		t.Fatalf("preview %v, %d bytes", b, len(m.Preview))
	}
}

func TestEveryOrientationLandsTheRedEdgeWhereEXIFSays(t *testing.T) {
	// Where the source's left edge ends up: 1 left, 2 right, 3 right, 4 left, 5 top, 6 top, 7 bottom, 8 bottom.
	want := map[uint16]string{1: "left", 2: "right", 3: "right", 4: "left", 5: "top", 6: "top", 7: "bottom", 8: "bottom"}
	for o, side := range want {
		m, err := Make(withExif(t, marked(400, 200), o))
		if err != nil {
			t.Fatal(err)
		}
		img := decode(t, m.Photo)
		b := img.Bounds()
		at := map[string]color.Color{"left": img.At(5, b.Dy()/2), "right": img.At(b.Dx()-5, b.Dy()/2),
			"top": img.At(b.Dx()/2, 5), "bottom": img.At(b.Dx()/2, b.Dy()-5)}
		for s, c := range at {
			if reddish(c) != (s == side) {
				t.Fatalf("orientation %d: red at %s is %v (want only %s)", o, s, reddish(c), side)
			}
		}
	}
}

func TestATransparentPNGBecomesAJPEGOnWhite(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 300, 200))
	img.Set(150, 100, color.NRGBA{0, 0, 0, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	m, err := Make(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	out := decode(t, m.Photo)
	if out.Bounds().Dx() != 300 {
		t.Fatal("a small picture was resized")
	}
	if r, g, bl, _ := out.At(10, 10).RGBA(); r < 0xF000 || g < 0xF000 || bl < 0xF000 {
		t.Fatal("transparency didn't become white")
	}
}

func TestWhatIsNotAPictureOrTooBigIsRefused(t *testing.T) {
	if _, err := Make([]byte("\x00\x00\x00\x18ftypheic....")); err != ErrFormat {
		t.Fatalf("HEIC: %v", err)
	}
	// A PNG header that claims 10000 × 6000 (60 MP): refused before it's decoded.
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewGray(image.Rect(0, 0, 1, 1)))
	hdr := b.Bytes()
	binary.BigEndian.PutUint32(hdr[16:], 10000)
	binary.BigEndian.PutUint32(hdr[20:], 6000)
	binary.BigEndian.PutUint32(hdr[29:], crc32.ChecksumIEEE(hdr[12:29])) // IHDR's CRC
	if _, err := Make(hdr); err == nil || err == ErrFormat {
		t.Fatalf("60 MP: %v", err)
	}
}
