/*
===============================================================================
 LAPSLens | App | FlowLayout.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Left-to-right layout that wraps between password groups, never inside one.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import SwiftUI

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------- //
// | Flow layout | //
// --------------- //
// A wrapping row layout, so a long password breaks between groups of four,  //
// never inside one.                                                         //
/// Lays subviews out left to right, wrapping onto new lines, so long
/// passwords wrap between character groups instead of mid-group.
struct FlowLayout: Layout {
    /// Space between groups on a line.
    var spacing: CGFloat = 14
    /// Space between lines.
    var lineSpacing: CGFloat = 8

    /// The size the groups need when wrapped to the proposed width.
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var lineHeight: CGFloat = 0
        var widest: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0, x + size.width > maxWidth {
                y += lineHeight + lineSpacing
                x = 0
                lineHeight = 0
            }
            widest = max(widest, x + size.width)
            x += size.width + spacing
            lineHeight = max(lineHeight, size.height)
        }
        return CGSize(width: widest, height: y + lineHeight)
    }

    /// Places each group, starting a new line when the next one doesn't fit.
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var lineHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX, x + size.width > bounds.maxX {
                y += lineHeight + lineSpacing
                x = bounds.minX
                lineHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            lineHeight = max(lineHeight, size.height)
        }
    }
}
