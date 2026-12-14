import SwiftUI

/// Two small pointed ears that sit on top of a message bubble.
struct CatEars: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        let earWidth: CGFloat = 16
        let inset: CGFloat = 12
        for x in [r.minX + inset, r.maxX - inset - earWidth] {
            p.move(to: CGPoint(x: x, y: r.maxY))
            p.addLine(to: CGPoint(x: x + earWidth * 0.38, y: r.minY + 2))
            p.addQuadCurve(to: CGPoint(x: x + earWidth * 0.62, y: r.minY + 2),
                           control: CGPoint(x: x + earWidth * 0.5, y: r.minY - 1))
            p.addLine(to: CGPoint(x: x + earWidth, y: r.maxY))
            p.closeSubpath()
        }
        return p
    }
}

extension View {
    /// Adds cat ears in the bubble’s own color, and room above for them.
    @ViewBuilder
    func catEars(_ on: Bool, color: Color) -> some View {
        if on {
            self
                .frame(minWidth: 60)
                .overlay(alignment: .top) {
                    CatEars().fill(color).frame(height: 11).offset(y: -10)
                }
                .padding(.top, 10)
        } else {
            self
        }
    }
}
