/*
Copyright 2026 The Knative Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package ingress

import (
	"context"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	apierrs "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	gatewayapi "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/fake"

	"knative.dev/net-gateway-api/pkg/reconciler/ingress/config"
	"knative.dev/net-gateway-api/pkg/reconciler/ingress/resources"
	reconcilertesting "knative.dev/net-gateway-api/pkg/reconciler/testing"
	"knative.dev/net-gateway-api/pkg/status"
	"knative.dev/networking/pkg/apis/networking"
	"knative.dev/networking/pkg/apis/networking/v1alpha1"
	networkcfg "knative.dev/networking/pkg/config"
	netingress "knative.dev/networking/pkg/ingress"
	"knative.dev/pkg/controller"
)

func tlsIngress(service string) *v1alpha1.Ingress {
	i := ing(withBasicSpec, withGatewayAPIClass)
	i.UID = "route-uid"
	split := &i.Spec.Rules[0].HTTP.Paths[0].Splits[0]
	split.ServiceName = service
	split.ServicePort = intstr.FromInt(networking.ServiceHTTPSPort)
	split.AppendHeaders = map[string]string{
		"Knative-Serving-Revision":  service,
		"Knative-Serving-Namespace": i.Namespace,
	}
	return i
}

func tlsContext(t *testing.T, ca string) context.Context {
	t.Helper()
	cfg := defaultConfig.DeepCopy()
	cfg.Network.SystemInternalTLS = networkcfg.EncryptionEnabled
	cfg.GatewayPlugin.SystemInternalTLSCAConfigMap = ca
	ctx := controller.WithEventRecorder(t.Context(), record.NewFakeRecorder(10))
	return config.ToContext(ctx, cfg)
}

func tlsReconciler(objects ...runtime.Object) (*Reconciler, *fake.Clientset) {
	client := fake.NewSimpleClientset(objects...)
	listers := reconcilertesting.NewListers(objects)
	return &Reconciler{
		statusManager: &fakeStatusManager{
			FakeIsProbeActive: func(types.NamespacedName) (status.ProbeState, bool) {
				return status.ProbeState{}, false
			},
			FakeDoProbes: func(context.Context, status.Backends) (status.ProbeState, error) {
				return status.ProbeState{Ready: true}, nil
			},
		},
		gwapiclient:            client,
		httprouteLister:        listers.GetHTTPRouteLister(),
		backendTLSPolicyLister: listers.GetBackendTLSPolicyLister(),
	}, client
}

func reconcileTLSIngress(t *testing.T, ctx context.Context, ing *v1alpha1.Ingress, objects ...runtime.Object) []clienttesting.Action {
	t.Helper()
	c, client := tlsReconciler(objects...)
	if err := c.ReconcileKind(ctx, ing.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	return client.Actions()
}

func assertActions(t *testing.T, actions []clienttesting.Action, want ...string) {
	t.Helper()
	got := make([]string, len(actions))
	for i, action := range actions {
		got[i] = action.GetVerb() + " " + action.GetResource().Resource
	}
	if !slices.Equal(got, want) {
		t.Fatalf("client actions = %q, want %q", got, want)
	}
}

func TestReconcileBackendTLS(t *testing.T) {
	ctx := tlsContext(t, "routing-ca")
	i := tlsIngress("rev-a")
	other := tlsIngress("rev-b").Spec.Rules[0]
	other.Visibility = v1alpha1.IngressVisibilityClusterLocal
	other.Hosts = []string{"internal.example.org"}
	i.Spec.Rules = append(i.Spec.Rules, other)

	// Both policies must precede either HTTPRoute, even with duplicate probe paths.
	actions := reconcileTLSIngress(t, ctx, i)
	assertActions(t, actions, "create backendtlspolicies", "create backendtlspolicies", "create httproutes", "create httproutes")
	for index, name := range []string{"rev-a", "rev-b"} {
		policy := actions[index].(clienttesting.CreateAction).GetObject().(*gatewayapi.BackendTLSPolicy)
		if policy.Namespace != i.Namespace || !hasIngressOwner(policy, i) || !managedBackendTLSPolicy(policy) {
			t.Errorf("unexpected policy metadata: %+v", policy.ObjectMeta)
		}
		want := gatewayapi.BackendTLSPolicySpec{
			TargetRefs: []gatewayapi.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayapi.LocalPolicyTargetReference{Kind: "Service", Name: gatewayapi.ObjectName(name)},
				SectionName:                ptr.To[gatewayapi.SectionName]("https"),
			}},
			Validation: gatewayapi.BackendTLSPolicyValidation{
				Hostname:          "data-plane.knative.dev",
				CACertificateRefs: []gatewayapi.LocalObjectReference{{Kind: "ConfigMap", Name: "routing-ca"}},
			},
		}
		if diff := cmp.Diff(want, policy.Spec); diff != "" {
			t.Errorf("BackendTLSPolicy (-want +got): %s", diff)
		}
	}
}

func TestSkipBackendTLS(t *testing.T) {
	for _, name := range []string{"disabled", "external trust management", "HTTP", "other HTTPS service"} {
		t.Run(name, func(t *testing.T) {
			ctx := tlsContext(t, "routing-ca")
			i := tlsIngress("rev")
			split := &i.Spec.Rules[0].HTTP.Paths[0].Splits[0]
			switch name {
			case "disabled":
				config.FromContext(ctx).Network.SystemInternalTLS = networkcfg.EncryptionDisabled
			case "external trust management":
				ctx = tlsContext(t, "")
			case "HTTP":
				split.ServicePort = intstr.FromInt(80)
			case "other HTTPS service":
				split.AppendHeaders = nil
			}
			assertActions(t, reconcileTLSIngress(t, ctx, i), "create httproutes")
		})
	}
}

func TestBackendTLSConfigRemoval(t *testing.T) {
	ctx := tlsContext(t, "")
	i := tlsIngress("rev")
	policy := resources.MakeBackendTLSPolicy(i, "rev", "routing-ca")
	assertActions(t, reconcileTLSIngress(t, ctx, i, policy), "create httproutes")

	deleting := policy.DeepCopy()
	deleting.DeletionTimestamp = ptr.To(metav1.Now())
	assertActions(t, reconcileTLSIngress(t, ctx, i, deleting), "create httproutes")

	i.Spec.Rules[0].HTTP.Paths[0].Splits[0].ServicePort = intstr.FromInt(networking.ServiceHTTPPort)
	assertActions(t, reconcileTLSIngress(t, ctx, i, policy), "create httproutes")

	ready := httpRoute(t, i.DeepCopy(), httpRouteReady)
	assertActions(t, reconcileTLSIngress(t, ctx, i, policy, ready), "delete backendtlspolicies")
}

func TestBackendTLSPolicySurvivesPendingRouteDeletion(t *testing.T) {
	ctx := tlsContext(t, "routing-ca")
	i := tlsIngress("rev")
	policy := resources.MakeBackendTLSPolicy(i, "rev", "routing-ca")
	current := httpRoute(t, i.DeepCopy(), httpRouteReady)
	tag := tlsIngress("tagged-rev")
	tag.Spec.Rules[0].Hosts = []string{"tag.example.com"}
	tagRoute := httpRoute(t, tag).(*gatewayapi.HTTPRoute)
	tagRoute.Finalizers = []string{"example.com/gateway"}
	tagPolicy := resources.MakeBackendTLSPolicy(i, "tagged-rev", "routing-ca")

	actions := reconcileTLSIngress(t, ctx, i, current, policy, tagPolicy, tagRoute)
	assertActions(t, actions, "delete httproutes")

	tagRoute.DeletionTimestamp = ptr.To(metav1.Now())
	assertActions(t, reconcileTLSIngress(t, ctx, i, current, policy, tagPolicy, tagRoute))

	actions = reconcileTLSIngress(t, ctx, i, current, policy, tagPolicy)
	assertActions(t, actions, "delete backendtlspolicies")
	if name := actions[0].(clienttesting.DeleteAction).GetName(); name != tagPolicy.Name {
		t.Fatalf("deleted policy %q, want %q", name, tagPolicy.Name)
	}
}

func TestSharedBackendTLSPolicy(t *testing.T) {
	ctx := tlsContext(t, "rotated-ca")
	route := tlsIngress("rev")
	mapping := route.DeepCopy()
	mapping.Name, mapping.UID = "mapped", "mapped-uid"
	policy := resources.MakeBackendTLSPolicy(route, "rev", "original-ca")

	c, client := tlsReconciler(policy)
	if _, err := c.reconcileBackendTLS(ctx, mapping); err != nil {
		t.Fatal(err)
	}
	assertActions(t, client.Actions(), "update backendtlspolicies")
	updated := client.Actions()[0].(clienttesting.UpdateAction).GetObject().(*gatewayapi.BackendTLSPolicy)
	if len(policy.OwnerReferences) != 1 || updated.Spec.Validation.CACertificateRefs[0].Name != "rotated-ca" {
		t.Fatal("expected CA update without mutating the cache")
	}
	var keys []types.NamespacedName
	enqueuePolicyOwners(cache.DeletedFinalStateUnknown{Obj: updated}, func(key types.NamespacedName) {
		keys = append(keys, key)
	})
	if diff := cmp.Diff([]types.NamespacedName{{Namespace: "ns", Name: "name"}, {Namespace: "ns", Name: "mapped"}}, keys); diff != "" {
		t.Fatalf("owners to requeue (-want +got): %s", diff)
	}

	c, client = tlsReconciler(updated)
	if _, err := c.reconcileBackendTLS(ctx, mapping); err != nil || len(client.Actions()) != 0 {
		t.Fatalf("unexpected repeat reconciliation: %v, %v", err, client.Actions())
	}
	if err := c.releaseBackendTLSPolicy(ctx, route, updated); err != nil {
		t.Fatal(err)
	}
	assertActions(t, client.Actions(), "update backendtlspolicies")
	remaining := client.Actions()[0].(clienttesting.UpdateAction).GetObject().(*gatewayapi.BackendTLSPolicy)
	if len(remaining.OwnerReferences) != 1 || remaining.OwnerReferences[0].UID != mapping.UID {
		t.Errorf("lost the other owner: %v", remaining.OwnerReferences)
	}
}

func TestShareExistingBackendTLSPolicyAfterConfigRemoval(t *testing.T) {
	ctx := tlsContext(t, "")
	route := tlsIngress("rev")
	policy := resources.MakeBackendTLSPolicy(route, "rev", "original-ca")
	mapping := route.DeepCopy()
	mapping.Name, mapping.UID = "mapped", "mapped-uid"

	actions := reconcileTLSIngress(t, ctx, mapping, policy)
	assertActions(t, actions, "update backendtlspolicies", "create httproutes")
	shared := actions[0].(clienttesting.UpdateAction).GetObject().(*gatewayapi.BackendTLSPolicy)
	if !hasIngressOwner(shared, route) || !hasIngressOwner(shared, mapping) {
		t.Fatalf("expected both owners: %v", shared.OwnerReferences)
	}
	if diff := cmp.Diff(policy.Spec, shared.Spec); diff != "" {
		t.Errorf("changed trust configuration after removing the key (-want +got): %s", diff)
	}
}

func TestBackendTLSConflictBlocksPublication(t *testing.T) {
	ctx := tlsContext(t, "routing-ca")
	for _, name := range []string{resources.BackendTLSPolicyName("rev"), "existing-policy"} {
		t.Run(name, func(t *testing.T) {
			i := tlsIngress("rev")
			// The conflict must be detected before writing the other backend's policy.
			path := &i.Spec.Rules[0].HTTP.Paths[0]
			path.Splits = append(path.Splits, tlsIngress("another-rev").Spec.Rules[0].HTTP.Paths[0].Splits[0])
			for j := range path.Splits {
				path.Splits[j].Percent = 50
			}
			external := resources.MakeBackendTLSPolicy(i, "rev", "other-ca")
			external.Name = name
			external.OwnerReferences = nil
			external.Labels = nil
			c, client := tlsReconciler(external)
			if err := c.ReconcileKind(ctx, i); err == nil || len(client.Actions()) != 0 {
				t.Fatalf("expected conflict before any writes: %v, %v", err, client.Actions())
			}
		})
	}
}

func TestBackendTLSPolicyWriteRacePreservesReady(t *testing.T) {
	ctx := tlsContext(t, "routing-ca")
	for _, verb := range []string{"create", "update", "delete"} {
		t.Run(verb, func(t *testing.T) {
			i := tlsIngress("rev")
			makeItReady(i)
			var objects []runtime.Object
			if verb != "create" {
				objects = append(objects, resources.MakeBackendTLSPolicy(i, "rev", "old-ca"))
			}
			if verb == "delete" {
				i.Spec.Rules[0].HTTP.Paths[0].Splits[0].ServicePort = intstr.FromInt(networking.ServiceHTTPPort)
				objects = append(objects, httpRoute(t, i.DeepCopy(), httpRouteReady))
			}
			c, client := tlsReconciler(objects...)
			client.PrependReactor(verb, "backendtlspolicies", func(a clienttesting.Action) (bool, runtime.Object, error) {
				resource := a.GetResource().GroupResource()
				name := resources.BackendTLSPolicyName("rev")
				if verb == "create" {
					return true, nil, apierrs.NewAlreadyExists(resource, name)
				}
				return true, nil, apierrs.NewConflict(resource, name, nil)
			})
			err := c.ReconcileKind(ctx, i)
			if requeue, _ := controller.IsRequeueKey(err); !requeue || !i.IsReady() {
				t.Fatalf("expected a retry without losing readiness, got %v, status %+v", err, i.Status)
			}
		})
	}
}

func TestBackendTLSPolicySurvivesProbeTransition(t *testing.T) {
	ctx := tlsContext(t, "routing-ca")
	previous, next := tlsIngress("rev-a"), tlsIngress("rev-b")
	old := resources.MakeBackendTLSPolicy(previous, "rev-a", "routing-ca")
	old.ResourceVersion, old.UID = "42", "old-policy"
	current := httpRoute(t, previous, httpRouteReady)
	hash, err := netingress.InsertProbe(next.DeepCopy())
	if err != nil {
		t.Fatal(err)
	}

	reconcile := func(version string, objects ...runtime.Object) []clienttesting.Action {
		t.Helper()
		c, client := tlsReconciler(objects...)
		c.statusManager = &fakeStatusManager{
			FakeIsProbeActive: func(types.NamespacedName) (status.ProbeState, bool) {
				return status.ProbeState{Version: version, Ready: version != ""}, version != ""
			},
			FakeDoProbes: func(context.Context, status.Backends) (status.ProbeState, error) {
				// The final route update still needs a successful probe.
				return status.ProbeState{Ready: version != "tr-"+hash}, nil
			},
		}
		if err := c.ReconcileKind(ctx, next.DeepCopy()); err != nil {
			t.Fatalf("probe %q: %v", version, err)
		}
		return client.Actions()
	}

	actions := reconcile("", old, current)
	assertActions(t, actions, "create backendtlspolicies", "update httproutes")
	newPolicy := actions[0].(clienttesting.CreateAction).GetObject()
	endpointRoute := actions[1].(clienttesting.UpdateAction).GetObject()

	actions = reconcile("ep-"+hash, old, newPolicy, endpointRoute)
	assertActions(t, actions, "update httproutes")
	transitionRoute := actions[0].(clienttesting.UpdateAction).GetObject()

	actions = reconcile("tr-"+hash, old, newPolicy, transitionRoute)
	assertActions(t, actions, "update httproutes")
	finalRoute := actions[0].(clienttesting.UpdateAction).GetObject()

	actions = reconcile(hash, old, newPolicy, finalRoute)
	assertActions(t, actions, "delete backendtlspolicies")
	deletion := actions[0].(clienttesting.DeleteAction)
	pre := deletion.GetDeleteOptions().Preconditions
	if deletion.GetName() != old.Name || pre == nil || ptr.Deref(pre.UID, "") != old.UID || ptr.Deref(pre.ResourceVersion, "") != old.ResourceVersion {
		t.Errorf("unexpected delete: %+v", deletion)
	}
}
