// Package photo (D15) makes what a phone makes of a picture before it seals it: a clean JPEG of at most 2048 px and a
// preview of at most 160 px and 64 KiB, both from the pixels only, so no EXIF, GPS, XMP or maker note leaves this
// computer (Android's PhotoPicker and Previews.kt, iOS's PhotoResizer and PreviewMaker; docs/protocol/README.md, "Media").
package photo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif" // a GIF's first frame
	"image/jpeg"
	_ "image/png"
)

const (
	MaxSide        = 2048     // the apps' cap on the long side
	Quality        = 85       // Android's JPEG quality (iOS: 0.8)
	PreviewSide    = 160      // the preview's long side
	MaxPixels      = 50e6     // noo-core's MetadataStripper refuses more
	MaxInputBytes  = 64 << 20 // what this reads of one file
	maxPreviewSeal = 64 << 10 // the server's cap on a preview's sealed blob
	sealOverhead   = 9 + 16   // NOOM header and one chunk's tag
	MaxPreview     = maxPreviewSeal - sealOverhead
)

// ErrFormat: not a picture this reads. HEIC and WebP need converting first (macOS: `sips -s format jpeg in.heic --out out.jpg`).
var ErrFormat = errors.New("not a JPEG, PNG or GIF picture (convert HEIC or WebP to JPEG first)")

// Made is one picture, ready to seal: the photo and its preview, both image/jpeg.
type Made struct {
	Photo, Preview []byte
	Width, Height  int
}

// Plan is the core's photo_plan (noo-agent's `photo_plan`, the phones' `media_photo_plan`): the sizes a picture is
// made to. K3: the rule is the core's, this package only draws the pixels, as the phones' own image code does.
type Plan struct {
	MaxSide         int `json:"max_side"`
	Quality         int `json:"quality"`
	PreviewMaxSide  int `json:"preview_max_side"`
	PreviewMaxBytes int `json:"preview_max_bytes"`
}

// DefaultPlan is the core's plan as this build knows it, for Make.
var DefaultPlan = Plan{MaxSide: MaxSide, Quality: Quality, PreviewMaxSide: PreviewSide, PreviewMaxBytes: maxPreviewSeal}

// Config reads a picture's format ("jpeg", "png", "gif"), size and pixels' count, for the core's plan.
func Config(src []byte) (format string, w, h int, err error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(src))
	if err != nil {
		return "", 0, 0, ErrFormat
	}
	return format, cfg.Width, cfg.Height, nil
}

// Make reads a picture's bytes and makes its photo and preview.
func Make(src []byte) (*Made, error) { return MakeWith(src, DefaultPlan) }

// MakeWith makes them to the core's plan. Every picture is drawn again as a JPEG (a GIF's first frame), whatever the
// plan allows to stay as it came: only pixels leave this computer, never a file's metadata.
func MakeWith(src []byte, plan Plan) (*Made, error) {
	if plan.MaxSide <= 0 || plan.PreviewMaxSide <= 0 || plan.Quality <= 0 || plan.Quality > 100 {
		plan = DefaultPlan
	}
	maxPreview := plan.PreviewMaxBytes - sealOverhead
	if maxPreview <= 0 || maxPreview > MaxPreview {
		maxPreview = MaxPreview
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(src))
	if err != nil {
		return nil, ErrFormat
	}
	if float64(cfg.Width)*float64(cfg.Height) > MaxPixels {
		return nil, fmt.Errorf("the picture is %d×%d, over 50 megapixels", cfg.Width, cfg.Height)
	}
	img, _, err := image.Decode(bytes.NewReader(src))
	if err != nil {
		return nil, ErrFormat
	}
	if format == "jpeg" {
		img = orient(img, jpegOrientation(src))
	}
	full := flatten(fit(img, plan.MaxSide))
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, full, &jpeg.Options{Quality: plan.Quality}); err != nil {
		return nil, err
	}
	small := fit(full, plan.PreviewMaxSide)
	var preview []byte
	for _, q := range []int{60, 40, 20} {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, small, &jpeg.Options{Quality: q}); err != nil {
			return nil, err
		}
		if preview = b.Bytes(); len(preview) <= maxPreview {
			break
		}
	}
	if len(preview) > maxPreview {
		preview = nil // the apps leave it out too; the photo still goes
	}
	r := full.Bounds()
	return &Made{Photo: photo.Bytes(), Preview: preview, Width: r.Dx(), Height: r.Dy()}, nil
}

// flatten draws the picture on white (a PNG's transparency), as Android does before its JPEG.
func flatten(img image.Image) *image.RGBA {
	r := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, r.Dx(), r.Dy()))
	draw.Draw(out, out.Bounds(), &image.Uniform{color.White}, image.Point{}, draw.Src)
	draw.Draw(out, out.Bounds(), img, r.Min, draw.Over)
	return out
}

// fit scales the picture down (never up) so its long side is at most side, averaging each output pixel's area.
func fit(img image.Image, side int) image.Image {
	r := img.Bounds()
	w, h := r.Dx(), r.Dy()
	if w <= side && h <= side {
		return img
	}
	nw, nh := side, max(1, h*side/w)
	if h > w {
		nw, nh = max(1, w*side/h), side
	}
	src := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(src, src.Bounds(), img, r.Min, draw.Src)
	out := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		y0, y1 := y*h/nh, max((y+1)*h/nh, y*h/nh+1)
		for x := 0; x < nw; x++ {
			x0, x1 := x*w/nw, max((x+1)*w/nw, x*w/nw+1)
			var sr, sg, sb, sa, n uint64
			for yy := y0; yy < y1; yy++ {
				p := src.Pix[yy*src.Stride+x0*4 : yy*src.Stride+x1*4]
				for i := 0; i < len(p); i += 4 {
					sr, sg, sb, sa = sr+uint64(p[i]), sg+uint64(p[i+1]), sb+uint64(p[i+2]), sa+uint64(p[i+3])
					n++
				}
			}
			o := out.Pix[y*out.Stride+x*4:]
			o[0], o[1], o[2], o[3] = uint8(sr/n), uint8(sg/n), uint8(sb/n), uint8(sa/n)
		}
	}
	return out
}

// jpegOrientation reads EXIF's Orientation (tag 0x0112 in IFD0) from a JPEG's APP1, 1 when there is none.
func jpegOrientation(b []byte) int {
	if len(b) < 4 || b[0] != 0xFF || b[1] != 0xD8 {
		return 1
	}
	for i := 2; i+4 <= len(b); {
		if b[i] != 0xFF {
			return 1
		}
		marker := b[i+1]
		if marker == 0xDA || marker == 0xD9 { // the scan: no EXIF after it
			return 1
		}
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		if n < 2 || i+2+n > len(b) {
			return 1
		}
		seg := b[i+4 : i+2+n]
		if marker == 0xE1 && len(seg) > 14 && string(seg[:6]) == "Exif\x00\x00" {
			return tiffOrientation(seg[6:])
		}
		i += 2 + n
	}
	return 1
}

func tiffOrientation(t []byte) int {
	if len(t) < 8 {
		return 1
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 1
	}
	ifd := int(bo.Uint32(t[4:]))
	if ifd < 8 || ifd+2 > len(t) {
		return 1
	}
	count := int(bo.Uint16(t[ifd:]))
	for k := 0; k < count; k++ {
		e := ifd + 2 + 12*k
		if e+12 > len(t) {
			return 1
		}
		if bo.Uint16(t[e:]) == 0x0112 {
			if v := int(bo.Uint16(t[e+8:])); v >= 1 && v <= 8 {
				return v
			}
			return 1
		}
	}
	return 1
}

// orient turns the pixels the way EXIF says (1–8), since the JPEG made here carries no EXIF.
func orient(img image.Image, o int) image.Image {
	if o <= 1 || o > 8 {
		return img
	}
	r := img.Bounds()
	w, h := r.Dx(), r.Dy()
	ow, oh := w, h
	if o >= 5 {
		ow, oh = h, w
	}
	out := image.NewRGBA(image.Rect(0, 0, ow, oh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var dx, dy int
			switch o {
			case 2:
				dx, dy = w-1-x, y
			case 3:
				dx, dy = w-1-x, h-1-y
			case 4:
				dx, dy = x, h-1-y
			case 5:
				dx, dy = y, x
			case 6:
				dx, dy = h-1-y, x
			case 7:
				dx, dy = h-1-y, w-1-x
			case 8:
				dx, dy = y, w-1-x
			}
			out.Set(dx, dy, img.At(r.Min.X+x, r.Min.Y+y))
		}
	}
	return out
}
