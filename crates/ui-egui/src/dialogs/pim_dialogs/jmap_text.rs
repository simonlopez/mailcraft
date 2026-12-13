//! Restricted JMAP text editing in the read-only event/contact views. The
//! standard forms stay read-only: their other fields cannot yet be round-tripped.

use egui::{RichText, Ui};
use mailcraft_engine::{
    Session,
    model::pim::{JmapEditField, JmapEditStatus},
};
use serde_json::json;

use crate::{Action, theme::Tokens, widgets};

pub(crate) fn text_edit(ui: &mut Ui, s: &Session, t: &Tokens, account: &str, uid: &str, field: JmapEditField, acts: &mut Vec<Action>) {
    if s.jmap_only {
        return;
    }
    let Some(pim) = s.pim.get(account) else { return };
    let label = match field {
        JmapEditField::EventTitle => tl!("Subject"),
        JmapEditField::EventDescription => tl!("Notes"),
        JmapEditField::ContactName => tl!("Name"),
    };
    let code = match field {
        JmapEditField::EventTitle => "eventTitle",
        JmapEditField::EventDescription => "eventDescription",
        JmapEditField::ContactName => "contactName",
    };
    if let Some(edit) = pim.jmap_edits.iter().find(|e| e.uid == uid && e.field.calendar() == field.calendar()) {
        // Only display the field actually queued, not the same status twice.
        if edit.field != field {
            return;
        }
        let status = match edit.status {
            JmapEditStatus::Pending => tl!("JMAP edit pending"),
            JmapEditStatus::Conflict => tl!("JMAP edit conflicts with the server"),
            JmapEditStatus::Refused => tl!("JMAP edit refused by the server"),
            JmapEditStatus::ScopeChanged => tl!("JMAP edit belongs to a previous connection"),
        };
        ui.label(RichText::new(status).color(t.dim).small());
        ui.label(RichText::new(label).color(t.text));
        ui.label(&edit.desired);
        if edit.status != JmapEditStatus::Pending && widgets::secondary(ui, "Discard").clicked() {
            acts.push(Action::Run(
                "pim.jmapDiscardEdit",
                json!({
                    "account":account, "objectId":edit.id, "field":code
                }),
            ));
        }
        return;
    }
    let Some((id, original)) = pim.jmap_text_target(uid, field) else { return };
    // Draft state is local to this object/field and original server value. A
    // remote update resets an unsaved draft instead of silently rebasing it.
    let key = ui.scope_id().with((account, id, code, original.as_str()));
    egui::CollapsingHeader::new(format!("{} · {label}", tl!("Edit"))).id_salt((account, id, code)).show(ui, |ui| {
        let mut draft: String = ui.data(|d| d.get_temp(key)).unwrap_or_else(|| original.clone());
        if field == JmapEditField::EventDescription {
            ui.add(widgets::text_area(&mut draft).desired_rows(3).desired_width(f32::INFINITY).char_limit(16_384));
        } else {
            ui.add_sized([ui.available_width(), crate::sizes::CONTROL_H], widgets::line_edit(&mut draft).char_limit(16_384));
        }
        ui.data_mut(|d| d.insert_temp(key, draft.clone()));
        let ready = draft != original
            && draft.len() <= 64 * 1024
            && !draft.contains('\0')
            && (field == JmapEditField::EventDescription || !draft.trim().is_empty());
        if widgets::primary_button(ui, "Save", t, ready).clicked() {
            acts.push(Action::Run(
                "pim.jmapEdit",
                json!({
                    "account":account,"objectId":id,"field":code,"value":draft
                }),
            ));
        }
    });
}
