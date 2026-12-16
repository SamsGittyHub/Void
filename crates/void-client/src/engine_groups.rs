//! Group conversations (D-035), as the engine runs them.
//!
//! A group is a list of members and a name, held by every member, with one
//! member — the admin, who made it — the only one who changes either. A post
//! goes to each member over the pairwise session with them. The admin, who
//! has a session with every member, also forwards each post it receives to
//! the rest, so members who are not each other's contacts still hear each
//! other. Copies of one post share an id, and a receiver keeps the first.
//!
//! A child module of `engine`, so it works on the engine's own state.

use std::collections::BTreeSet;

use void_proto::group::{
    truncate, GroupBody, GroupId, GroupMessage, Member, PostContent, PostId, MAX_MEMBERS,
    MAX_MEMBER_NAME_LEN, MAX_NAME_LEN,
};
use void_store::model::{Group, GroupPost};

use super::{
    new_message_id, Attachment, ClientError, ClientResult, Content, DeliveryState, Direction,
    Engine, Kind, ReceivedMessage, StoredMessage, Zeroize,
};

impl Engine {
    /// Every group this device knows, including ones its user has left.
    #[must_use]
    pub fn groups(&self) -> Vec<&Group> {
        self.groups.values().collect()
    }

    /// One group.
    #[must_use]
    pub fn group(&self, id: &GroupId) -> Option<&Group> {
        self.groups.get(id)
    }

    /// Whether `id` names a group rather than a contact.
    #[must_use]
    pub fn is_group(&self, id: &[u8; 32]) -> bool {
        self.groups.contains_key(id)
    }

    /// The name to show for a member of `group`: the user's own name for
    /// them if they are a contact, else what the admin called them.
    #[must_use]
    pub fn member_name(&self, group: &Group, fingerprint: &[u8; 32]) -> String {
        if fingerprint == &self.fingerprint() {
            return "You".to_string();
        }
        if let Some(c) = self.sessions.get(fingerprint) {
            if !c.contact.local_name.is_empty() {
                return c.contact.local_name.clone();
            }
        }
        group
            .members
            .iter()
            .find(|m| &m.fingerprint == fingerprint)
            .map(|m| m.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Someone".to_string())
    }

    /// Make a group of the user and `members`, every one of them a contact.
    /// The user is its admin. Each member is sent the group's state at once.
    pub fn create_group(
        &mut self,
        name: &str,
        members: &[[u8; 32]],
        now: u64,
    ) -> ClientResult<GroupId> {
        let me = self.fingerprint();
        let roster = self.roster(members, &[])?;
        if roster.len() < 2 {
            return Err(ClientError::NoSuchContact);
        }
        let id = void_crypto::rand::bytes32().map_err(|_| ClientError::Entropy)?;
        let group = Group {
            id,
            name: truncate(name.trim(), MAX_NAME_LEN).to_string(),
            admin: me,
            epoch: 1,
            members: roster,
            active: true,
            created_at: now,
        };
        self.groups.insert(id, group);
        self.persist_group(&id)?;
        let others: Vec<String> = members
            .iter()
            .filter_map(|fp| self.groups.get(&id).map(|g| self.member_name(g, fp)))
            .collect();
        self.store_notice(
            &id,
            &format!("You made the group with {}.", others.join(", ")),
            now,
        );
        self.broadcast_state(&id, &[]);
        Ok(id)
    }

    /// Change who is in a group the user made: `members` is everyone but the
    /// user. Those added are sent the state; so are those removed, so they
    /// know.
    pub fn set_group_members(
        &mut self,
        id: &GroupId,
        members: &[[u8; 32]],
        now: u64,
    ) -> ClientResult<()> {
        let group = self.admin_group(id)?;
        let old: Vec<Member> = group.members.clone();
        let roster = self.roster(members, &old)?;
        let removed: Vec<[u8; 32]> = old
            .iter()
            .map(|m| m.fingerprint)
            .filter(|fp| !roster.iter().any(|m| &m.fingerprint == fp))
            .collect();
        let added: Vec<[u8; 32]> = roster
            .iter()
            .map(|m| m.fingerprint)
            .filter(|fp| !old.iter().any(|m| &m.fingerprint == fp))
            .collect();
        if removed.is_empty() && added.is_empty() {
            return Ok(());
        }
        let names = |engine: &Engine, fps: &[[u8; 32]]| -> String {
            let g = engine.groups.get(id).expect("checked above");
            fps.iter()
                .map(|fp| engine.member_name(g, fp))
                .collect::<Vec<_>>()
                .join(", ")
        };
        // Name the removed while they are still on the roster to name them.
        let removed_names = names(self, &removed);
        if let Some(g) = self.groups.get_mut(id) {
            g.members = roster;
            g.epoch += 1;
        }
        self.persist_group(id)?;
        if !added.is_empty() {
            let added_names = names(self, &added);
            self.store_notice(id, &format!("You added {added_names}."), now);
        }
        if !removed.is_empty() {
            self.store_notice(id, &format!("You removed {removed_names}."), now);
        }
        self.broadcast_state(id, &removed);
        Ok(())
    }

    /// Rename a group the user made.
    pub fn rename_group(&mut self, id: &GroupId, name: &str, now: u64) -> ClientResult<()> {
        self.admin_group(id)?;
        let name = truncate(name.trim(), MAX_NAME_LEN).to_string();
        if let Some(g) = self.groups.get_mut(id) {
            if g.name == name {
                return Ok(());
            }
            g.name.clone_from(&name);
            g.epoch += 1;
        }
        self.persist_group(id)?;
        self.store_notice(id, &format!("You renamed the group “{name}”."), now);
        self.broadcast_state(id, &[]);
        Ok(())
    }

    /// Leave a group. The admin leaving closes it for everyone; anyone else
    /// tells the admin, who tells the rest. The history stays.
    pub fn leave_group(&mut self, id: &GroupId, now: u64) -> ClientResult<()> {
        let me = self.fingerprint();
        let group = self.groups.get(id).ok_or(ClientError::NoSuchContact)?;
        if !group.active {
            return Ok(());
        }
        if group.admin == me {
            let everyone: Vec<[u8; 32]> = group.members.iter().map(|m| m.fingerprint).collect();
            if let Some(g) = self.groups.get_mut(id) {
                g.members.clear();
                g.epoch += 1;
            }
            self.broadcast_state(id, &everyone);
            self.store_notice(id, "You closed the group.", now);
        } else {
            let admin = group.admin;
            let _ = self.send_content(
                &admin,
                &Content::Group(GroupMessage {
                    group: *id,
                    body: GroupBody::Leave,
                }),
            );
            self.store_notice(id, "You left the group.", now);
        }
        if let Some(g) = self.groups.get_mut(id) {
            g.active = false;
        }
        self.persist_group(id)
    }

    /// Send a post to a group: one copy to each member this device has a
    /// session with, all sharing one id and one stored message.
    pub(super) fn send_group_post(
        &mut self,
        id: &GroupId,
        content: PostContent,
        now: u64,
    ) -> ClientResult<u64> {
        let me = self.fingerprint();
        let group = self.groups.get(id).ok_or(ClientError::NoSuchContact)?;
        if !group.active {
            return Err(ClientError::NotInGroup);
        }
        let recipients: Vec<[u8; 32]> = group
            .members
            .iter()
            .map(|m| m.fingerprint)
            .filter(|fp| *fp != me)
            .filter(|fp| self.sessions.get(fp).is_some_and(|s| s.contact.can_send()))
            .collect();
        if recipients.is_empty() {
            return Err(ClientError::NoSuchContact);
        }
        let post_id: PostId = void_crypto::rand::bytes16().map_err(|_| ClientError::Entropy)?;
        let (body, attachment) = match &content {
            PostContent::Text(t) => (t.clone(), None),
            PostContent::Attachment(a) => (a.caption.clone(), Some(a.clone())),
        };
        let message = Content::Group(GroupMessage {
            group: *id,
            body: GroupBody::Post {
                id: post_id,
                author: me,
                content,
            },
        });
        let record = self.store_group_message(
            id,
            &body,
            Direction::Outgoing,
            now,
            attachment,
            Some(GroupPost {
                author: me,
                id: post_id,
            }),
        );
        self.seen_posts.insert(post_id);
        let mut first = None;
        for fp in recipients {
            if let Ok(message_id) = self.send_content_stored(&fp, &message, record) {
                first.get_or_insert(message_id);
            }
        }
        first.ok_or(ClientError::NoSuchContact)
    }

    /// Act on a group message from `sender`. Returns what to tell the
    /// platform: a post, or a notice about the group, under the group's id.
    pub(super) fn receive_group_message(
        &mut self,
        sender: [u8; 32],
        message: GroupMessage,
        now: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let id = message.group;
        match message.body {
            GroupBody::State {
                epoch,
                name,
                members,
            } => Ok(self.apply_state(sender, id, epoch, name, members, now)),
            GroupBody::Post {
                id: post_id,
                author,
                content,
            } => self.apply_post(sender, id, post_id, author, content, now),
            GroupBody::Leave => Ok(self.apply_leave(sender, id, now)),
        }
    }

    fn apply_state(
        &mut self,
        sender: [u8; 32],
        id: GroupId,
        epoch: u64,
        name: String,
        members: Vec<Member>,
        now: u64,
    ) -> Option<ReceivedMessage> {
        let me = self.fingerprint();
        let includes_me = members.iter().any(|m| m.fingerprint == me);
        let mut notices = Vec::new();
        match self.groups.get(&id) {
            None => {
                // Only an invitation into a group is worth learning a group
                // from, and only from someone in it.
                if !includes_me || !members.iter().any(|m| m.fingerprint == sender) {
                    return None;
                }
                let group = Group {
                    id,
                    name,
                    admin: sender,
                    epoch,
                    members,
                    active: true,
                    created_at: now,
                };
                let admin = self.member_name(&group, &sender);
                let others: Vec<String> = group
                    .members
                    .iter()
                    .filter(|m| m.fingerprint != me && m.fingerprint != sender)
                    .map(|m| self.member_name(&group, &m.fingerprint))
                    .collect();
                notices.push(if others.is_empty() {
                    format!("{admin} added you to the group.")
                } else {
                    format!("{admin} added you, with {}.", others.join(", "))
                });
                self.groups.insert(id, group);
            }
            Some(group) => {
                // One source of truth: the admin, and only forward in time.
                if group.admin != sender || epoch <= group.epoch || !group.active {
                    return None;
                }
                let old = group.clone();
                let admin = self.member_name(&old, &sender);
                let mut new = old.clone();
                new.epoch = epoch;
                new.name.clone_from(&name);
                new.members = members;
                if new.members.is_empty() {
                    notices.push(format!("{admin} closed the group."));
                    new.active = false;
                } else if !includes_me {
                    notices.push(format!("{admin} removed you from the group."));
                    new.active = false;
                } else {
                    for m in new
                        .members
                        .iter()
                        .filter(|m| !old.has_member(&m.fingerprint))
                    {
                        notices.push(format!(
                            "{admin} added {}.",
                            self.member_name(&new, &m.fingerprint)
                        ));
                    }
                    for m in old
                        .members
                        .iter()
                        .filter(|m| !new.has_member(&m.fingerprint))
                    {
                        notices.push(format!(
                            "{} is no longer in the group.",
                            self.member_name(&old, &m.fingerprint)
                        ));
                    }
                    if old.name != new.name {
                        notices.push(format!("{admin} renamed the group “{}”.", new.name));
                    }
                }
                self.groups.insert(id, new);
            }
        }
        let _ = self.persist_group(&id);
        for n in &notices {
            self.store_notice(&id, n, now);
        }
        notices.pop().map(|text| ReceivedMessage {
            contact_fingerprint: id,
            text,
            attachment: None,
            author: None,
        })
    }

    fn apply_post(
        &mut self,
        sender: [u8; 32],
        id: GroupId,
        post_id: PostId,
        author: [u8; 32],
        content: PostContent,
        now: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let me = self.fingerprint();
        let Some(group) = self.groups.get(&id) else {
            return Ok(None);
        };
        if !group.active || !group.has_member(&sender) || !group.has_member(&author) || author == me
        {
            return Ok(None);
        }
        // Someone else's words are taken only from the admin, who forwards.
        if author != sender && sender != group.admin {
            return Ok(None);
        }
        let forward = group.admin == me && author == sender;
        let recipients: Vec<[u8; 32]> = group
            .members
            .iter()
            .map(|m| m.fingerprint)
            .filter(|fp| *fp != me && *fp != author)
            .collect();
        if !self.seen_posts.insert(post_id) || self.has_post(&id, &post_id) {
            return Ok(None);
        }
        let (text, attachment) = match &content {
            PostContent::Text(t) => (t.clone(), None),
            PostContent::Attachment(a) => (a.caption.clone(), Some(a.clone())),
        };
        self.store_group_message(
            &id,
            &text,
            Direction::Incoming,
            now,
            attachment.clone(),
            Some(GroupPost {
                author,
                id: post_id,
            }),
        );
        if forward {
            let message = Content::Group(GroupMessage {
                group: id,
                body: GroupBody::Post {
                    id: post_id,
                    author,
                    content,
                },
            });
            for fp in recipients {
                let _ = self.send_content(&fp, &message);
            }
        }
        Ok(Some(ReceivedMessage {
            contact_fingerprint: id,
            text,
            attachment,
            author: Some(author),
        }))
    }

    fn apply_leave(&mut self, sender: [u8; 32], id: GroupId, now: u64) -> Option<ReceivedMessage> {
        let me = self.fingerprint();
        let group = self.groups.get(&id)?;
        if group.admin != me || !group.active || !group.has_member(&sender) || sender == me {
            return None;
        }
        let name = self.member_name(group, &sender);
        if let Some(g) = self.groups.get_mut(&id) {
            g.members.retain(|m| m.fingerprint != sender);
            g.epoch += 1;
        }
        let _ = self.persist_group(&id);
        let text = format!("{name} left the group.");
        self.store_notice(&id, &text, now);
        self.broadcast_state(&id, &[]);
        Some(ReceivedMessage {
            contact_fingerprint: id,
            text,
            attachment: None,
            author: None,
        })
    }

    /// The group, if the user is its admin and it is still open.
    fn admin_group(&self, id: &GroupId) -> ClientResult<&Group> {
        let group = self.groups.get(id).ok_or(ClientError::NoSuchContact)?;
        if group.admin != self.fingerprint() || !group.active {
            return Err(ClientError::NotInGroup);
        }
        Ok(group)
    }

    /// The user, then each of `members`: contacts by the user's name for
    /// them, or — for someone already on `existing` who is no longer a
    /// contact — by the name they had.
    fn roster(&self, members: &[[u8; 32]], existing: &[Member]) -> ClientResult<Vec<Member>> {
        let me = self.fingerprint();
        let mut seen = BTreeSet::new();
        let mut roster = vec![Member {
            fingerprint: me,
            name: truncate(&self.settings.invite_name, MAX_MEMBER_NAME_LEN).to_string(),
        }];
        seen.insert(me);
        for fp in members {
            if !seen.insert(*fp) {
                continue;
            }
            let name = if let Some(s) = self.sessions.get(fp) {
                s.contact.local_name.clone()
            } else if let Some(m) = existing.iter().find(|m| &m.fingerprint == fp) {
                m.name.clone()
            } else {
                return Err(ClientError::NoSuchContact);
            };
            roster.push(Member {
                fingerprint: *fp,
                name: truncate(&name, MAX_MEMBER_NAME_LEN).to_string(),
            });
        }
        if roster.len() > MAX_MEMBERS {
            return Err(ClientError::GroupTooLarge);
        }
        Ok(roster)
    }

    /// Send the group's current state to every member and to `also`.
    fn broadcast_state(&mut self, id: &GroupId, also: &[[u8; 32]]) {
        let me = self.fingerprint();
        let Some(group) = self.groups.get(id) else {
            return;
        };
        let message = Content::Group(GroupMessage {
            group: *id,
            body: GroupBody::State {
                epoch: group.epoch,
                name: group.name.clone(),
                members: group.members.clone(),
            },
        });
        let mut recipients: Vec<[u8; 32]> = group.members.iter().map(|m| m.fingerprint).collect();
        recipients.extend_from_slice(also);
        recipients.sort_unstable();
        recipients.dedup();
        for fp in recipients.into_iter().filter(|fp| *fp != me) {
            let _ = self.send_content(&fp, &message);
        }
    }

    /// Encrypt `content` to one contact and queue it, behind messages already
    /// waiting. Not stored as a message.
    fn send_content(&mut self, fingerprint: &[u8; 32], content: &Content) -> ClientResult<u64> {
        self.send_content_stored(fingerprint, content, None)
    }

    /// [`Engine::send_content`], moving the stored message `record` to "Sent"
    /// once this and every other copy of it has been deposited.
    fn send_content_stored(
        &mut self,
        fingerprint: &[u8; 32],
        content: &Content,
        record: Option<u64>,
    ) -> ClientResult<u64> {
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }
        let mut plaintext = content.encode();
        let encrypted = session.established.ratchet.encrypt(&plaintext);
        plaintext.zeroize();
        let payload = encrypted.map_err(|_| ClientError::Protocol)?.encode();
        let deposit_key = super::send_key(&session.established, clock);
        self.persist_session(*fingerprint)?;
        let message_id = new_message_id()?;
        if let (Some(record), Some(persisted)) = (record, self.persisted.as_mut()) {
            persisted.outgoing_messages.insert(message_id, record);
        }
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            record,
            false,
            // A post wakes the reader's phone; membership changes do not.
            matches!(
                content,
                Content::Group(void_proto::group::GroupMessage {
                    body: void_proto::group::GroupBody::Post { .. },
                    ..
                })
            )
            .then_some(void_proto::push::WakeKind::Message),
        )?;
        Ok(message_id)
    }

    fn store_group_message(
        &mut self,
        id: &GroupId,
        text: &str,
        direction: Direction,
        now: u64,
        attachment: Option<Attachment>,
        post: Option<GroupPost>,
    ) -> Option<u64> {
        self.persisted.as_ref()?;
        let expiry = self.message_expiry(id, now);
        let mut msg = self.stored_message(*id, text, direction, now);
        msg.attachment = attachment;
        msg.group_post = post;
        let mut payload = msg.encode();
        let persisted = self.persisted.as_mut()?;
        let inserted = persisted.store.insert(Kind::Message, expiry, &payload).ok();
        payload.zeroize();
        let _ = persisted.store.flush();
        inserted
    }

    fn store_notice(&mut self, id: &GroupId, text: &str, now: u64) {
        if self.persisted.is_none() {
            return;
        }
        let expiry = self.message_expiry(id, now);
        let mut msg = self.stored_message(*id, text, Direction::Incoming, now);
        msg.notice = true;
        msg.delivery = DeliveryState::Received;
        let payload = msg.encode();
        if let Some(persisted) = self.persisted.as_mut() {
            let _ = persisted.store.insert(Kind::Message, expiry, &payload);
            let _ = persisted.store.flush();
        }
    }

    /// Whether a copy of this post is already stored.
    fn has_post(&self, id: &GroupId, post: &PostId) -> bool {
        let Some(persisted) = &self.persisted else {
            return false;
        };
        let Ok(records) = persisted.store.list(Kind::Message) else {
            return false;
        };
        records.iter().any(|r| {
            StoredMessage::decode(&r.payload).is_ok_and(|m| {
                &m.contact_fingerprint == id && m.group_post.is_some_and(|p| &p.id == post)
            })
        })
    }

    pub(super) fn persist_group(&mut self, id: &GroupId) -> ClientResult<()> {
        let Some(group) = self.groups.get(id) else {
            return Ok(());
        };
        let payload = group.encode();
        let Some(persisted) = self.persisted.as_mut() else {
            return Ok(());
        };
        super::upsert(
            &mut *persisted.store,
            &mut persisted.groups,
            *id,
            Kind::Group,
            &payload,
        )?;
        persisted.store.flush().map_err(|_| ClientError::Storage)
    }
}
