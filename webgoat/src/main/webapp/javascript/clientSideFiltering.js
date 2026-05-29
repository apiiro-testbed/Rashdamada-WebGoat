var dataFetched = false;

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Sanitize the server response before injecting it into the DOM to
        	// prevent stored/reflected Cross-Site Scripting (XSS) attacks.
        	// The AJAX response is treated as untrusted input because the
        	// requesting `userId` is user-controlled and could influence the
        	// markup returned by the server.
        	newdiv.innerHTML = sanitizeAjaxResponseHtml(result);
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + encodeURIComponent(userId),true);
    xmlHttp.send(null);
  }

/**
 * Sanitizes an HTML string by parsing it inside an inert document (so no
 * scripts run, no images are fetched, no event handlers fire), removing
 * elements and attributes that can execute JavaScript, and returning the
 * resulting safe HTML string.
 *
 * This is a minimal, dependency-free sanitizer suitable for the employee
 * table fragment returned by `/lessons/Ajax/clientSideFiltering.jsp`. If
 * the wider application introduces a richer use case, prefer a vetted
 * library such as DOMPurify.
 */
function sanitizeAjaxResponseHtml(html) {
    if (html == null) {
        return "";
    }
    if (typeof DOMParser === "undefined") {
        // Defensive fallback for legacy browsers without DOMParser:
        // refuse to render arbitrary HTML and escape it instead.
        var fallback = document.createElement("div");
        fallback.appendChild(document.createTextNode(String(html)));
        return fallback.innerHTML;
    }

    var parsed = new DOMParser().parseFromString(
        "<!DOCTYPE html><html><body><div id=\"__sanitize_root\">" + html + "</div></body></html>",
        "text/html"
    );
    var root = parsed.getElementById("__sanitize_root");
    if (!root) {
        return "";
    }

    var dangerousTags = [
        "script", "style", "iframe", "object", "embed",
        "link", "meta", "base", "form", "svg", "math"
    ];
    for (var t = 0; t < dangerousTags.length; t++) {
        var matches = root.getElementsByTagName(dangerousTags[t]);
        // getElementsByTagName returns a live collection; iterate backwards
        // so removal doesn't skip siblings.
        for (var i = matches.length - 1; i >= 0; i--) {
            if (matches[i].parentNode) {
                matches[i].parentNode.removeChild(matches[i]);
            }
        }
    }

    var all = root.getElementsByTagName("*");
    for (var k = 0; k < all.length; k++) {
        var el = all[k];
        var attrs = el.attributes;
        for (var a = attrs.length - 1; a >= 0; a--) {
            var attrName = attrs[a].name;
            var attrValue = attrs[a].value || "";
            var lname = attrName.toLowerCase();
            // Strip inline event handlers (onclick, onerror, onmouseover, ...).
            if (lname.indexOf("on") === 0) {
                el.removeAttribute(attrName);
                continue;
            }
            // Strip URL attributes that point at scriptable schemes.
            if (lname === "href" || lname === "src" || lname === "xlink:href" ||
                lname === "action" || lname === "formaction" || lname === "background") {
                var normalized = attrValue.replace(/[\s\u0000-\u001F]+/g, "").toLowerCase();
                if (normalized.indexOf("javascript:") === 0 ||
                    normalized.indexOf("vbscript:") === 0 ||
                    normalized.indexOf("data:text/html") === 0) {
                    el.removeAttribute(attrName);
                }
            }
        }
    }

    return root.innerHTML;
}