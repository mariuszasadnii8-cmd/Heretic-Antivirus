fn main() {
    let icon_path = std::path::Path::new("assets/icon.ico");
    if !icon_path.exists() {
        let _ = std::fs::create_dir_all("assets");
        let _ = heretic_icon::write();
    }

    if icon_path.exists() {
        winres::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .set("ProductName", "Heretic")
            .set("FileDescription", "Heretic Antivirus")
            .set("LegalCopyright", "Heretic")
            .compile()
            .expect("failed to embed Windows resources");
    }
}

mod heretic_icon {
    pub fn write() -> std::io::Result<()> {
        let sizes = vec![16u32, 32, 48, 64, 128, 256];
        let mut images = Vec::new();
        
        for size in sizes {
            let rgba = generate_icon(size);
            images.push((size, rgba));
        }
        
        write_multi_ico("assets/icon.ico", &images)
    }

    fn generate_icon(size: u32) -> Vec<u8> {
        let mut rgba = vec![0u8; (size * size * 4) as usize];
        let scale = size as f32 / 32.0;
        
        for y in 0..size {
            for x in 0..size {
                let idx = ((y * size + x) * 4) as usize;
                let cx = (x as f32 / scale) - 15.5;
                let cy = (y as f32 / scale) - 14.0;
                
                let shield = cy > -12.0 && cy < 10.0 && (cx.abs() / (14.0 - cy * 0.35)) < 1.0;
                let h = (cx >= 11.0 && cx <= 13.0 && cy >= 8.0 && cy <= 22.0)
                    || (cx >= 19.0 && cx <= 21.0 && cy >= 8.0 && cy <= 22.0)
                    || (cx >= 13.0 && cx <= 19.0 && cy >= 14.0 && cy <= 16.0);
                
                if shield || h {
                    rgba[idx] = 220;
                    rgba[idx + 1] = 220;
                    rgba[idx + 2] = 220;
                    rgba[idx + 3] = 255;
                }
            }
        }
        rgba
    }

    fn write_multi_ico(path: &str, images: &[(u32, Vec<u8>)]) -> std::io::Result<()> {
        let mut ico = Vec::new();
        let count = images.len() as u16;
        
        ico.extend_from_slice(&[0, 0, 1, 0]);
        ico.extend_from_slice(&count.to_le_bytes());
        
        let mut data_offset = 6 + (16 * count) as u32;
        let mut image_data = Vec::new();
        
        for (size, rgba) in images {
            let w = if *size >= 256 { 0 } else { *size as u8 };
            let h = if *size >= 256 { 0 } else { *size as u8 };
            
            ico.extend_from_slice(&[w, h]);
            ico.extend_from_slice(&[0, 0]);
            ico.extend_from_slice(&[1, 0]);
            ico.extend_from_slice(&[32, 0]);
            ico.extend_from_slice(&data_offset.to_le_bytes());
            
            let dib_data = create_png_dib(rgba, *size);
            data_offset += dib_data.len() as u32;
            image_data.extend_from_slice(&dib_data);
        }
        
        ico.extend_from_slice(&image_data);
        std::fs::write(path, ico)
    }

    fn create_png_dib(rgba: &[u8], size: u32) -> Vec<u8> {
        let mut dib = Vec::new();
        let row = ((size * 4 + 3) / 4) * 4;
        let image_size = row * size;
        
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&(size as i32).to_le_bytes());
        dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
        dib.extend_from_slice(&1i16.to_le_bytes());
        dib.extend_from_slice(&32i16.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());
        dib.extend_from_slice(&image_size.to_le_bytes());
        dib.extend_from_slice(&[0; 16]);
        
        for y in (0..size).rev() {
            for x in 0..size {
                let i = ((y * size + x) * 4) as usize;
                dib.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
            }
            dib.extend(std::iter::repeat(0u8).take((row - size * 4) as usize));
        }
        dib.extend(std::iter::repeat(0u8).take((row * size) as usize));
        dib
    }
}
