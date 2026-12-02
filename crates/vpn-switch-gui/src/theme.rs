use egui::{Color32, Sense, Stroke, Ui, Vec2, Visuals};

/// Calm utility accent (teal-ish, not purple AI default).
pub const ACCENT: Color32 = Color32::from_rgb(32, 120, 120);
pub const DANGER: Color32 = Color32::from_rgb(180, 55, 55);
pub const STATUS_OK: Color32 = Color32::from_rgb(46, 140, 80);
pub const STATUS_WARN: Color32 = Color32::from_rgb(190, 150, 40);
pub const STATUS_ERR: Color32 = Color32::from_rgb(190, 60, 60);
pub const STATUS_OFF: Color32 = Color32::from_rgb(120, 120, 120);

pub fn apply_system_visuals(ctx: &egui::Context) {
    // Follow egui dark/light from OS when available
    let mut visuals = if ctx.style().visuals.dark_mode {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    ctx.set_visuals(visuals);
}

/// Compact on/off switch. Returns true when the value toggled.
/// When `enabled` is false the knob still reflects `on`, but clicks are ignored.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool, enabled: bool) -> bool {
    let desired = Vec2::new(40.0, 22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let changed = enabled && response.clicked();
    if changed {
        *on = !*on;
    }
    let visuals = ui.style().interact(&response);
    let mut track = if *on { ACCENT } else { visuals.bg_fill };
    let mut knob = Color32::from_gray(245);
    if !enabled {
        track = Color32::from_rgba_unmultiplied(track.r(), track.g(), track.b(), 140);
        knob = Color32::from_gray(200);
    }
    ui.painter()
        .rect_filled(rect.shrink(1.0), 11.0, track);
    let knob_r = 8.0;
    let knob_x = if *on {
        rect.right() - knob_r - 4.0
    } else {
        rect.left() + knob_r + 4.0
    };
    ui.painter()
        .circle_filled(egui::pos2(knob_x, rect.center().y), knob_r, knob);
    if !enabled {
        response.on_hover_text("подождите...");
    } else if response.hovered() && *on {
        response.on_hover_text("выключить / отменить");
    }
    changed
}
