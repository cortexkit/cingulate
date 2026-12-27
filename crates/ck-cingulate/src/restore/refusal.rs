use std::io;

use cortexkit_restore::answer::{codes, Answer, HereNow};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    InUse,
    OtherModule,
    FolderUnreadable,
    UpdateRequired,
    NoRoom,
    NoDestination,
    WouldDelete,
    HereUnreadable,
    RunUnknown,
}

impl Refusal {
    pub(super) fn io(error: io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            Self::NoRoom
        } else {
            Self::HereUnreadable
        }
    }

    pub(super) fn folder(error: cortexkit_restore::folder::FolderError) -> Self {
        if error.code() == codes::OTHER_MODULE {
            Self::OtherModule
        } else {
            Self::FolderUnreadable
        }
    }

    pub(super) fn answer(self) -> Answer {
        let (code, sentence) = match self {
            Self::InUse => (
                codes::IN_USE,
                "Stop the module before bringing back its data.",
            ),
            Self::OtherModule => (
                codes::OTHER_MODULE,
                "The backup folder is for another module.",
            ),
            Self::FolderUnreadable => (
                codes::FOLDER_UNREADABLE,
                "The backup folder could not be read.",
            ),
            Self::UpdateRequired => (codes::UPDATE_REQUIRED, "Update CortexKit first."),
            Self::NoRoom => (codes::NO_ROOM, "There is not enough room on the disk."),
            Self::NoDestination => (
                codes::NO_DESTINATION,
                "The data folder on this computer could not be found.",
            ),
            Self::WouldDelete => (
                codes::WOULD_DELETE,
                "The data on this computer can't be read. The backup would take its place.",
            ),
            Self::HereUnreadable => (
                codes::HERE_UNREADABLE,
                "The data on this computer could not be read.",
            ),
            Self::RunUnknown => (
                codes::RUN_UNKNOWN,
                "The service has not confirmed this restore run.",
            ),
        };
        let mut answer = Answer::refused(code, sentence);
        if self == Self::WouldDelete {
            answer.here_now.push(HereNow::unreadable_store());
        }
        answer
    }
}
