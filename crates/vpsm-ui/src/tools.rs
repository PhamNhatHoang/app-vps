//! Tab "Tiện ích" và hai tab NRO: nối global `Tools` với lớp tải tệp.
//!
//! Ba tab dùng chung một danh mục và một cơ chế tải; khác nhau chỉ ở phần
//! `Section` của mỗi mục.

use crate::job::{self, Msg, Refresh};
use crate::state::App;
use crate::{AppWindow, ToolRow, Tools};
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use vpsm_core::audit::Category;
use vpsm_core::catalog::Section;
use vpsm_core::ops::{download, Outcome};

/// Nhóm mà nút "Mở thư mục" trỏ tới.
///
/// Chỉ tab Tiện ích còn nút này; hai tab NRO giải nén thẳng ra Desktop nên
/// không có gì để mở.
const FOLDER_SECTION: Section = Section::Utility;

/// Thứ tự ba danh sách trong `tool_models`.
const SECTIONS: [Section; 3] = [Section::Utility, Section::Teamobi, Section::Bang];

impl App {
    pub fn install_tools(self: &Rc<Self>, ui: &AppWindow) {
        let g = ui.global::<Tools>();
        g.set_download_dir(
            download::dest_dir(FOLDER_SECTION)
                .display()
                .to_string()
                .into(),
        );

        let mut models = Vec::new();
        for section in SECTIONS {
            let rows: Vec<ToolRow> = self
                .catalog
                .section(section)
                .into_iter()
                .map(|item| ToolRow {
                    id: item.id.as_str().into(),
                    name: item.name.as_str().into(),
                    description: item.description.as_str().into(),
                    status: "".into(),
                    progress: 0.0,
                    busy: false,
                    installable: false,
                })
                .collect();
            models.push(Rc::new(VecModel::from(rows)));
        }

        g.set_utilities(ModelRc::from(models[0].clone()));
        g.set_teamobi(ModelRc::from(models[1].clone()));
        g.set_bang(ModelRc::from(models[2].clone()));
        *self.tool_models.borrow_mut() = models;

        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_download(move |id| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.download_tool(&ui, id.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_install(move |id| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.install_tool(&ui, id.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_open_folder(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let outcome = Outcome::from_result(
                        Category::System,
                        "Mở thư mục tải về",
                        download::open_dest_dir(FOLDER_SECTION),
                    );
                    app.finish(&ui, outcome, Refresh::None);
                }
            });
        }
    }

    /// Cập nhật một dòng trong danh sách tải.
    ///
    /// Phải quét cả ba danh sách vì id là duy nhất trên toàn danh mục nhưng
    /// lời gọi tới đây không cho biết nó thuộc tab nào.
    pub fn set_tool_status(&self, _ui: &AppWindow, id: &str, status: &str, busy: bool, ratio: f32) {
        for model in self.tool_models.borrow().iter() {
            for i in 0..model.row_count() {
                let Some(mut row) = model.row_data(i) else {
                    continue;
                };
                if row.id != id {
                    continue;
                }
                row.status = status.into();
                row.busy = busy;
                row.progress = ratio;
                model.set_row_data(i, row);
                return;
            }
        }
    }

    /// Ghi nhận một mục vừa tải xong có trình cài đặt chạy được.
    pub fn set_tool_installer(&self, _ui: &AppWindow, id: &str, path: std::path::PathBuf) {
        self.installers.borrow_mut().insert(id.to_string(), path);
        self.mark_installable(id, true);
    }

    fn mark_installable(&self, id: &str, value: bool) {
        for model in self.tool_models.borrow().iter() {
            for i in 0..model.row_count() {
                let Some(mut row) = model.row_data(i) else {
                    continue;
                };
                if row.id != id {
                    continue;
                }
                row.installable = value;
                model.set_row_data(i, row);
                return;
            }
        }
    }

    /// Chạy trình cài đặt đã tải về.
    ///
    /// Chạy rời và không khóa giao diện: trình cài đặt sẽ mở cửa sổ của nó và
    /// hỏi người dùng, có thể mất vài phút. Khóa màn hình để đợi một hộp
    /// thoại của chương trình khác chỉ làm cả hai cùng đứng hình.
    fn install_tool(&self, ui: &AppWindow, id: &str) {
        if self.busy(ui) {
            return;
        }
        let Some(path) = self.installers.borrow().get(id).cloned() else {
            return;
        };
        let name = self
            .catalog
            .find(id)
            .map(|i| i.name.clone())
            .unwrap_or_else(|| id.to_string());

        let result = download::run_installer(&path);
        // Tệp không còn ở đó nữa thì nút "Cài đặt" đang nói dối; trả nó về
        // "Tải về" để người dùng có đường đi tiếp.
        if result.is_err() && !path.is_file() {
            self.installers.borrow_mut().remove(id);
            self.mark_installable(id, false);
        }

        let outcome = Outcome::from_result(Category::System, &format!("Cài đặt {name}"), result);
        self.finish(ui, outcome, Refresh::None);
    }

    fn download_tool(&self, ui: &AppWindow, id: &str) {
        if self.busy(ui) {
            return;
        }
        let Some(item) = self.catalog.find(id).cloned() else {
            return;
        };

        // Lần tải mới làm bản cũ hết hiệu lực ngay, kể cả khi lần này hỏng:
        // một nút "Cài đặt" trỏ vào tệp của lần tải trước là cách lặng lẽ
        // nhất để cài nhầm phiên bản.
        self.installers.borrow_mut().remove(id);
        self.mark_installable(id, false);

        self.begin(ui, id, &format!("Đang tải {}…", item.name));
        self.set_tool_status(ui, id, "Đang kết nối…", true, 0.0);

        let tx = self.tx.clone();
        let Some(weak) = self.weak.borrow().clone() else {
            return;
        };
        let refresh = Refresh::Tool(item.id.clone());
        let tool_id = item.id.clone();
        let tool_id_done = item.id.clone();
        let name = item.name.clone();

        std::thread::spawn(move || {
            let cancel = Arc::new(AtomicBool::new(false));
            // Gửi tiến trình theo mốc phần trăm chứ không theo từng khối:
            // một tệp 200 MB có hơn ba nghìn khối, và đánh thức luồng giao
            // diện ba nghìn lần chỉ để dịch thanh tiến trình vài pixel là
            // lãng phí đúng thứ tài nguyên mà cả chương trình này tiết kiệm.
            let mut last_percent = u32::MAX;
            let result = download::fetch(&item, cancel, |progress| {
                let percent = (progress.ratio() * 100.0) as u32;
                if percent == last_percent {
                    return;
                }
                last_percent = percent;
                job::send(
                    &tx,
                    &weak,
                    Msg::Progress {
                        tool_id: tool_id.clone(),
                        label: progress.label(),
                        ratio: progress.ratio(),
                    },
                );
            });

            let outcome = match result {
                Ok(done) => {
                    if download::installer_kind(&done.path).is_some() {
                        job::send(
                            &tx,
                            &weak,
                            Msg::Installable {
                                tool_id: tool_id_done.clone(),
                                path: done.path.clone(),
                            },
                        );
                    }
                    Outcome::ok(Category::System, format!("{name}: {}", done.summary()))
                }
                Err(e) => Outcome::fail(Category::System, format!("Tải {name} thất bại — {e}")),
            };
            job::send(&tx, &weak, Msg::Done { outcome, refresh });
        });
    }
}
