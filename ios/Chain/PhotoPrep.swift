import UIKit

/// Shrinks a picked photo and re-encodes it as JPEG. Redrawing drops EXIF
/// metadata, including location, before anything is encrypted or sent.
enum PhotoPrep {
    struct Prepared {
        var jpeg: Data
        var thumb: Data?
        var width: Int
        var height: Int
    }

    static func prepare(_ data: Data, maxEdge: CGFloat = 2048) -> Prepared? {
        guard let image = UIImage(data: data) else { return nil }
        let full = redraw(image, maxEdge: maxEdge)
        guard let jpeg = full.jpegData(compressionQuality: 0.8) else { return nil }
        let thumb = redraw(image, maxEdge: 40).jpegData(compressionQuality: 0.5)
        return Prepared(jpeg: jpeg, thumb: thumb, width: Int(full.size.width), height: Int(full.size.height))
    }

    private static func redraw(_ image: UIImage, maxEdge: CGFloat) -> UIImage {
        let size = image.size
        let scale = min(1, maxEdge / max(size.width, size.height))
        let target = CGSize(width: (size.width * scale).rounded(), height: (size.height * scale).rounded())
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        return UIGraphicsImageRenderer(size: target, format: format).image { _ in
            image.draw(in: CGRect(origin: .zero, size: target))
        }
    }
}
