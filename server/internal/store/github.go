package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// GitHubLink connects a webssh account to a GitHub account for sign-in.
type GitHubLink struct {
	UserID   string
	GitHubID int64
	Login    string
}

func (d *DB) LinkGitHub(ctx context.Context, l GitHubLink) error {
	_, err := d.sql.ExecContext(ctx, `INSERT INTO user_github (user_id, github_id, login, linked_at) VALUES (?,?,?,?)
		ON CONFLICT (user_id) DO UPDATE SET github_id=excluded.github_id, login=excluded.login, linked_at=excluded.linked_at`,
		l.UserID, l.GitHubID, l.Login, time.Now().Unix())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrExists // that GitHub account is linked to someone else
	}
	return err
}

func (d *DB) UnlinkGitHub(ctx context.Context, userID string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM user_github WHERE user_id=?`, userID)
	return err
}

func (d *DB) GitHubForUser(ctx context.Context, userID string) (*GitHubLink, error) {
	return scanLink(d.sql.QueryRowContext(ctx, `SELECT user_id, github_id, login FROM user_github WHERE user_id=?`, userID))
}

func (d *DB) UserByGitHub(ctx context.Context, githubID int64) (*User, error) {
	return scanUser(d.sql.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = (SELECT user_id FROM user_github WHERE github_id=?)`, githubID))
}

func scanLink(row *sql.Row) (*GitHubLink, error) {
	var l GitHubLink
	err := row.Scan(&l.UserID, &l.GitHubID, &l.Login)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &l, err
}
