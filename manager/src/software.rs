//! Rasterize egui meshes into a top-down premultiplied BGRA buffer for DWM.
use egui::{
    epaint::{ClippedPrimitive, Primitive, Vertex, WHITE_UV},
    ColorImage, ImageData, TextureId, TexturesDelta,
};
use std::collections::HashMap;

#[derive(Default)]
pub struct Canvas {
    textures: HashMap<TextureId, ColorImage>,
    pixels: Vec<[u8; 4]>,
}

impl Canvas {
    // Reuse the older DIB for the next render without copying a full frame.
    pub fn exchange(&mut self, other: &mut Vec<[u8; 4]>) {
        std::mem::swap(&mut self.pixels, other);
    }
    pub fn render(
        &mut self,
        size: [usize; 2],
        scale: f32,
        delta: &mut TexturesDelta,
        shapes: &[ClippedPrimitive],
    ) -> &[[u8; 4]] {
        let [w, h] = size;
        for (id, patches) in delta.set.drain() {
            for patch in patches {
                let ImageData::Color(image) = patch.image;
                if let Some([x, y]) = patch.pos {
                    let base = self.textures.get_mut(&id).expect("font texture allocated");
                    let stride = base.resolution()[0];
                    let width = image.resolution()[0];
                    for (dy, row) in image.pixels().chunks_exact(width).enumerate() {
                        let start = (y + dy) * stride + x;
                        base.pixels_mut()[start..start + width].copy_from_slice(row);
                    }
                } else {
                    self.textures.insert(id, (*image).clone());
                }
            }
        }
        self.pixels.resize(w * h, [0; 4]);
        self.pixels.fill([0; 4]);
        for shape in shapes {
            let Primitive::Mesh(mesh) = &shape.primitive else {
                continue;
            };
            let Some(texture) = self.textures.get(&mesh.texture_id) else {
                continue;
            };
            let clip = shape.clip_rect;
            let left = (clip.left() * scale).round() as usize;
            let top = (clip.top() * scale).round() as usize;
            let right = ((clip.right() * scale).round() as usize).min(w);
            let bottom = ((clip.bottom() * scale).round() as usize).min(h);
            if right <= left || bottom <= top {
                continue;
            }
            for triangle in mesh.indices.chunks_exact(3) {
                let v = [0, 1, 2].map(|i| {
                    let mut vertex = mesh.vertices[triangle[i] as usize];
                    vertex.pos *= scale;
                    vertex
                });
                draw_triangle(&mut self.pixels, w, texture, v, [left, top, right, bottom]);
            }
        }
        for id in delta.free.drain() {
            self.textures.remove(&id);
        }
        &self.pixels
    }
}

fn blend(dst: &mut [u8; 4], [r, g, b, a]: [u8; 4]) {
    // Keep the alpha byte. DWM composites the entire client area over Acrylic.
    let inv = 255 - u16::from(a);
    for (out, src) in dst.iter_mut().zip([b, g, r, a]) {
        *out = src.saturating_add(((u16::from(*out) * inv + 127) / 255) as u8);
    }
}

fn draw_triangle(
    pixels: &mut [[u8; 4]],
    stride: usize,
    image: &ColorImage,
    mut v: [Vertex; 3],
    clip: [usize; 4],
) {
    let [left, top, right, bottom] = clip;
    v.sort_by(|a, b| a.pos.y.total_cmp(&b.pos.y));
    let [a, b, c] = v.map(|v| v.pos);
    let ab = b - a;
    let ac = c - a;
    let area = ab.x * ac.y - ab.y * ac.x;
    if area.abs() < 1e-6 {
        return;
    }
    let uniform = v.iter().all(|x| x.uv == WHITE_UV && x.color == v[0].color);
    let color = v[0].color.to_array();
    let colors = v.map(|v| v.color.to_array().map(f32::from));
    let [tw, th] = image.resolution();
    // Half-open spans at pixel centers prevent seams along shared edges.
    let start = |edge: f32| (edge - 0.5).ceil() as usize;
    for y in start(a.y).max(top)..start(c.y).min(bottom) {
        let cy = y as f32 + 0.5;
        let x0 = a.x + ac.x * (cy - a.y) / ac.y;
        let x1 = if cy < b.y {
            a.x + ab.x * (cy - a.y) / ab.y
        } else {
            b.x + (c.x - b.x) * (cy - b.y) / (c.y - b.y)
        };
        let lo = start(x0.min(x1)).max(left);
        let hi = start(x0.max(x1)).min(right);
        if lo >= hi {
            continue;
        }
        let row = &mut pixels[y * stride + lo..y * stride + hi];
        if uniform {
            if color[3] == 255 {
                row.fill([color[2], color[1], color[0], 255]);
            } else {
                for dst in row {
                    blend(dst, color)
                }
            }
            continue;
        }
        for (offset, dst) in row.iter_mut().enumerate() {
            let dx = (lo + offset) as f32 + 0.5 - a.x;
            let dy = cy - a.y;
            let wb = (dx * ac.y - dy * ac.x) / area;
            let wc = (ab.x * dy - ab.y * dx) / area;
            let wa = 1. - wb - wc;
            let uv = v[0].uv.to_vec2() * wa + v[1].uv.to_vec2() * wb + v[2].uv.to_vec2() * wc;
            let tx = ((uv.x * tw as f32) as usize).min(tw - 1);
            let ty = ((uv.y * th as f32) as usize).min(th - 1);
            let texel = image.pixels()[ty * tw + tx].to_array();
            let src = std::array::from_fn(|i| {
                let tint = colors[0][i] * wa + colors[1][i] * wb + colors[2][i] * wc;
                (tint * f32::from(texel[i]) / 255. + 0.5) as u8
            });
            blend(dst, src);
        }
    }
}
