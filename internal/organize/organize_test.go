package organize

import (
	"reflect"
	"testing"
)

func TestTagsAndMatch(t *testing.T) {
	if got := ParseTags(" work, WORK, , Личное, личное "); !reflect.DeepEqual(got, []string{"work", "Личное"}) {
		t.Fatal(got)
	}
	groups := []Group{{ID: "one", Name: "Работа"}}
	labels := Labels{GroupID: "one", Tags: []string{"Work", " Продакшен "}}
	for _, tc := range []struct {
		group string
		tags  []string
		want  bool
	}{
		{"", nil, true}, {"one", []string{"work", "продакшен"}, true},
		{"one", []string{"work", "missing"}, false}, {"other", nil, false}, {"-", nil, false},
	} {
		if got := Match(groups, labels, tc.group, tc.tags); got != tc.want {
			t.Fatalf("%+v: %v", tc, got)
		}
	}
	if !Match(nil, labels, "-", nil) || Match(nil, labels, "one", nil) {
		t.Fatal("удалённая группа должна считаться отсутствующей")
	}
}
