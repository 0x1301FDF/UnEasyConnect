package client

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"math"
)

// Recover the module grid from the seven-module top-left finder pattern.
// Sampling module centers avoids blurring a scaled gateway bitmap in the terminal.
func printGatewayQR(out io.Writer, data []byte) error {
	invalid := errors.New("登录二维码格式不支持，请使用桌面版")
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width != cfg.Height || cfg.Width < 21 || cfg.Width > 2048 {
		return invalid
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return invalid
	}
	dark := func(x, y int) bool { r, g, b, a := img.At(x, y).RGBA(); return a > 32767 && r+g+b < 3*32768 }
	left, right, top := cfg.Width, 0, cfg.Height
	for y := 0; y < cfg.Height; y++ {
		for x := 0; x < cfg.Width; x++ {
			if dark(x, y) {
				left = min(left, x)
				right = max(right, x)
				top = min(top, y)
			}
		}
	}
	span := right - left + 1
	if span < 21 || top+span > cfg.Height {
		return invalid
	}
	run := 0
	for run < span && dark(left+run, top) {
		run++
	}
	if run < 7 {
		return invalid
	}
	n := 17 + 4*int(math.Round((7*float64(span)/float64(run)-17)/4))
	if n < 21 || n > 177 || n > span {
		return invalid
	}
	dst := image.NewGray(image.Rect(0, 0, n, n))
	for y := range n {
		for x := range n {
			if !dark(left+(2*x+1)*span/(2*n), top+(2*y+1)*span/(2*n)) {
				dst.SetGray(x, y, color.Gray{Y: 255})
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, dst); err != nil {
		return err
	}
	return printQR(out, buf.Bytes(), "请核对登录信息，勿分享二维码。")
}
