//! Tab "Tối ưu": nối global `Tuning` với `vpsm_core::ops::tune`.

use crate::job::Refresh;
use crate::state::App;
use crate::{AppWindow, TuneRow, Tuning};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;
use vpsm_core::audit::Category;
use vpsm_core::ops::{tune, Outcome};

impl App {
    pub fn install_tuning(self: &Rc<Self>, ui: &AppWindow) {
        let g = ui.global::<Tuning>();

        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_toggle(move |id, enable| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.toggle_tune(&ui, id.as_str(), enable);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_refresh(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.refresh_tuning(&ui);
                }
            });
        }

        self.refresh_tuning(ui);
    }

    /// Đọc lại trạng thái thật của mọi mục.
    ///
    /// Gọi sau MỖI thao tác, kể cả khi thất bại: công tắc trên màn hình phải
    /// phản ánh hệ thống, không phản ánh ý định của người bấm.
    pub fn refresh_tuning(&self, ui: &AppWindow) {
        let rows: Vec<TuneRow> = tune::status_all()
            .into_iter()
            .map(|s| TuneRow {
                id: s.tune.id().into(),
                title: s.tune.title().into(),
                reason: s.tune.reason().into(),
                detail: s.detail.into(),
                applied: s.applied,
                available: s.available,
                needs_admin: s.tune.needs_admin(),
            })
            .collect();
        ui.global::<Tuning>()
            .set_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    fn toggle_tune(&self, ui: &AppWindow, id: &str, enable: bool) {
        if self.busy(ui) {
            return;
        }
        let Some(t) = tune::find(id) else {
            return;
        };

        let title = t.title();
        self.begin(
            ui,
            id,
            &format!(
                "Đang {} {}…",
                if enable { "áp dụng" } else { "hoàn tác" },
                title
            ),
        );

        self.spawn(Refresh::Tuning, move || {
            let label = if enable {
                title.to_string()
            } else {
                format!("Hoàn tác: {title}")
            };
            Outcome::from_result(Category::System, &label, t.apply(enable))
        });
    }
}
