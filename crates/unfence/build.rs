// Embeds the app icon (resource 101, the id the tray loads) like src/Unfence.rc.
fn main() {
    embed_resource::compile("unfence.rc", embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}
