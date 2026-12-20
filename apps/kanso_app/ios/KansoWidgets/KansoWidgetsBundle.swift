import SwiftUI
import WidgetKit

@main
struct KansoWidgetsBundle: WidgetBundle {
    var body: some Widget {
        KansoStatusWidget()
        if #available(iOS 18.0, *) {
            KansoToggleControl()
        }
    }
}
